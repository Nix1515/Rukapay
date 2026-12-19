

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const admin = require('firebase-admin');
const axios = require('axios');
require('dotenv').config();

const serviceAccount = require('./firebase-service-account.json');

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  databaseURL: process.env.DATABASE_URL
});

const db = admin.database();
const app = express();

app.use(cors());

// Capture raw bytes ONLY on the webhook route so HMAC verification matches exact wire payload
app.use(
  '/api/rukapay-webhook',
  express.raw({ type: 'application/json', limit: '1mb' })
);

// Normal JSON parser for all other routes
app.use(express.json());
app.get('/', (req, res) =>

res.sendFile(__dirname + '/index.html'));

// Server-side USD -> UGX conversion (UI stays in USD)
const EXCHANGE_RATES = {
  pro: { usd: 50, ugx: 187500 },
  bronze: { usd: 100, ugx: 375000 },
  platinum: { usd: 250, ugx: 937500 }
};

function normalizeUgPhone(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  if (digits.startsWith('256')) return digits;
  if (digits.startsWith('0')) return `256${digits.slice(1)}`;
  return digits;
}

function detectMno(phone256) {
  if (
    phone256.startsWith('25677') ||
    phone256.startsWith('25678') ||
    phone256.startsWith('25676')
  ) {
    return 'MTN';
  }
  return 'AIRTEL';
}

function safeTimingEqualHex(expectedHex, receivedHeader) {
  if (!receivedHeader || typeof receivedHeader !== 'string') return false;
  const cleaned = receivedHeader.replace(/^sha256=/i, '').trim();
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) return false;

  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const receivedBuf = Buffer.from(cleaned.toLowerCase(), 'hex');
  if (expectedBuf.length !== receivedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, receivedBuf);
}

function verifyRukaPaySignature(req, rawBodyBuffer) {
  const mode = (process.env.WEBHOOK_VERIFY_MODE || 'strict').toLowerCase();
  if (mode === 'off') return { ok: true, reason: 'disabled' };

  const secret = process.env.RUKAPAY_WEBHOOK_SECRET;
  const sigHeader =
    req.get('x-rukapay-signature') ||
    req.get('x-signature') ||
    req.get('x-webhook-signature');

  if (!secret) {
    if (mode === 'lenient') return { ok: true, reason: 'missing_secret_lenient' };
    return { ok: false, reason: 'missing_webhook_secret' };
  }

  if (!sigHeader) {
    if (mode === 'lenient') return { ok: true, reason: 'missing_header_lenient' };
    return { ok: false, reason: 'missing_signature_header' };
  }

  // Optional replay-window check when a timestamp header is supplied
  const tsHeader = req.get('x-rukapay-timestamp') || req.get('x-timestamp');
  const maxAgeSec = Number(process.env.WEBHOOK_MAX_AGE_SECONDS || 300);
  let signedPayload = rawBodyBuffer;

  if (tsHeader) {
    const parsedTs = Number(tsHeader);
    const tsSec = Number.isFinite(parsedTs)
      ? (parsedTs > 1e12 ? Math.floor(parsedTs / 1000) : parsedTs)
      : Math.floor(Date.parse(tsHeader) / 1000);

    if (!Number.isFinite(tsSec)) {
      return { ok: false, reason: 'invalid_timestamp' };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - tsSec) > maxAgeSec) {
      return { ok: false, reason: 'stale_timestamp' };
    }
    signedPayload = Buffer.concat([
      Buffer.from(`${tsHeader}.`, 'utf8'),
      rawBodyBuffer
    ]);
  }

  const digestHex = crypto
    .createHmac('sha256', secret)
    .update(signedPayload)
    .digest('hex');

  const rawDigestHex = crypto
    .createHmac('sha256', secret)
    .update(rawBodyBuffer)
    .digest('hex');

  const valid =
    safeTimingEqualHex(digestHex, sigHeader) ||
    safeTimingEqualHex(rawDigestHex, sigHeader);

  return valid ? { ok: true, reason: 'verified' } : { ok: false, reason: 'mismatch' };
}

// 1. Initiate Mobile Money Collection
app.post('/api/initiate-payment', async (req, res) => {
  const { uid, plan, phone, contactName, method } = req.body;
  const planKey = String(plan || '').toLowerCase();
  const planInfo = EXCHANGE_RATES[planKey];

  if (!uid || !planInfo) {
    return res.status(400).json({ status: 'error', message: 'Invalid user or plan' });
  }

  const formattedPhone = normalizeUgPhone(phone);
  if (formattedPhone.length !== 12) {
    return res.status(400).json({ status: 'error', message: 'Enter a valid Ugandan mobile number' });
  }

  try {
    const paymentRef = db.ref(`users/${uid}/payments`).push();
    const paymentId = paymentRef.key;
    const partnerReference = `PARTNER-${paymentId}`;
    const mnoProvider = detectMno(formattedPhone);

    await paymentRef.set({
      id: paymentId,
      partnerReference,
      plan: planKey,
      amount: planInfo.ugx,
      ugxAmount: planInfo.ugx,
      usdAmount: planInfo.usd,
      currency: 'UGX',
      method: method || 'phone',
      contactName: contactName || '',
      phone: formattedPhone,
      status: 'pending',
      date: new Date().toISOString()
    });

    // Index lookup by partnerReference for O(1) webhook matching
    await db.ref(`paymentIndex/${partnerReference}`).set({
      uid,
      paymentKey: paymentId,
      plan: planKey,
      ugxAmount: planInfo.ugx
    });

    await db.ref(`users/${uid}`).update({
      plan: planKey,
      status: 'pending',
      contactName: contactName || '',
      phone: formattedPhone
    });

    const rukaResponse = await axios.post(
      `${process.env.RUKAPAY_API_URL}/gateway/process-transfer`,
      {
        transactionMode: 'PARTNER_COLLECT_MNO',
        amount: planInfo.ugx,
        currency: 'UGX',
        phoneNumber: formattedPhone,
        mnoProvider,
        narration: `Titan ${planKey.toUpperCase()} - ${uid}`,
        partnerReference,
        callbackUrl: process.env.RUKAPAY_CALLBACK_URL
      },
      {
        headers: {
          'x-api-key': process.env.RUKAPAY_API_KEY,
          'Content-Type': 'application/json'
        }
      }
    );

    return res.json({
      status: 'success',
      paymentId,
      partnerReference,
      ugxAmount: planInfo.ugx,
      rukapayData: rukaResponse.data
    });
  } catch (error) {
    console.error('Payment initiation error:', error.response?.data || error.message);
    return res.status(500).json({
      status: 'error',
      message: error.response?.data?.message || error.message
    });
  }
});

// 2. RukaPay Webhook -> Verify Signature + Idempotent Activation + Safe Payout
app.post('/api/rukapay-webhook', async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body)
    ? req.body
    : Buffer.from(JSON.stringify(req.body || {}), 'utf8');

  const sigCheck = verifyRukaPaySignature(req, rawBody);
  if (!sigCheck.ok) {
    console.warn('Webhook rejected:', sigCheck.reason);
    return res.status(401).send('Invalid webhook signature');
  }

  let payload;
  try {
    payload = JSON.parse(rawBody.toString('utf8'));
  } catch (parseErr) {
    return res.status(400).send('Invalid JSON payload');
  }

  const {
    eventId,
    transactionStatus,
    partnerReference,
    transactionId
  } = payload || {};

  if (transactionStatus !== 'SUCCESS' || !partnerReference) {
    return res.status(200).send('Event acknowledged');
  }

  const eventKey = eventId || transactionId || `${partnerReference}:SUCCESS`;
  const ledgerRef = db.ref(`webhookEvents/${eventKey}`);

  try {
    // Atomic idempotency claim so concurrent retries never double-process
    const claimResult = await ledgerRef.transaction((current) => {
      if (current !== null) return; // abort: already claimed/processed
      return {
        status: 'processing',
        partnerReference,
        transactionId: transactionId || null,
        claimedAt: new Date().toISOString()
      };
    });

    if (!claimResult.committed) {
      return res.status(200).send('Duplicate webhook ignored');
    }

    // Fast lookup via index, with fallback scan for older records
    let indexData = (await db.ref(`paymentIndex/${partnerReference}`).once('value')).val();
    let targetUid = indexData?.uid || null;
    let foundPaymentKey = indexData?.paymentKey || null;

    if (!targetUid || !foundPaymentKey) {
      const usersSnapshot = await db.ref('users').once('value');
      usersSnapshot.forEach((userSnap) => {
        const payments = (userSnap.val() || {}).payments || {};
        Object.keys(payments).forEach((key) => {
          const pay = payments[key];
          if (
            pay.partnerReference === partnerReference ||
            `PARTNER-${pay.id}` === partnerReference
          ) {
            targetUid = userSnap.key;
            foundPaymentKey = key;
          }
        });
      });
    }

    if (!targetUid || !foundPaymentKey) {
      await ledgerRef.update({ status: 'unmatched', updatedAt: new Date().toISOString() });
      return res.status(200).send('Payment record not found');
    }

    const paymentSnap = await db
      .ref(`users/${targetUid}/payments/${foundPaymentKey}`)
      .once('value');
    const foundPayment = paymentSnap.val();

    if (!foundPayment) {
      await ledgerRef.update({ status: 'missing_payment', updatedAt: new Date().toISOString() });
      return res.status(200).send('Payment missing');
    }

    if (foundPayment.status === 'active') {
      await ledgerRef.update({ status: 'already_active', updatedAt: new Date().toISOString() });
      return res.status(200).send('Already processed');
    }

    const now = new Date();
    const renewal = new Date(now);
    renewal.setMonth(now.getMonth() + 1);

    await db.ref(`users/${targetUid}`).update({
      status: 'active',
      plan: foundPayment.plan,
      startedDate: now.toISOString(),
      renewalDate: renewal.toISOString()
    });

    await db.ref(`users/${targetUid}/payments/${foundPaymentKey}`).update({
      status: 'active',
      transactionId: transactionId || partnerReference,
      updatedAt: now.toISOString()
    });

    // Claim payout slot once per partnerReference so retries never double-pay
    const payoutRef = db.ref(`payouts/${partnerReference}`);
    const payoutClaim = await payoutRef.transaction((current) => {
      if (current !== null) return;
      return { status: 'initiated', createdAt: new Date().toISOString() };
    });

    if (payoutClaim.committed && process.env.PARTNER_PAYOUT_PHONE) {
      try {
        const payoutPhone = normalizeUgPhone(process.env.PARTNER_PAYOUT_PHONE);
        await axios.post(
          `${process.env.RUKAPAY_API_URL}/gateway/process-transfer`,
          {
            transactionMode: 'PARTNER_SEND_MNO',
            amount: foundPayment.ugxAmount,
            currency: 'UGX',
            phoneNumber: payoutPhone,
            mnoProvider: process.env.PARTNER_PAYOUT_MNO || detectMno(payoutPhone),
            narration: `Payout for ${partnerReference}`,
            partnerReference: `PAYOUT-${partnerReference}`
          },
          {
            headers: {
              'x-api-key': process.env.RUKAPAY_API_KEY,
              'Content-Type': 'application/json'
            }
          }
        );
        await payoutRef.update({ status: 'sent', sentAt: new Date().toISOString() });
      } catch (payoutErr) {
        console.error('Auto-payout failed:', payoutErr.response?.data || payoutErr.message);
        await payoutRef.update({ status: 'failed', updatedAt: new Date().toISOString() });
      }
    }

    await ledgerRef.update({
      status: 'completed',
      uid: targetUid,
      paymentKey: foundPaymentKey,
      completedAt: new Date().toISOString()
    });

    return res.status(200).send('Webhook processed');
  } catch (err) {
    console.error('Webhook error:', err);
    await ledgerRef.update({ status: 'error', updatedAt: new Date().toISOString() }).catch(() => {});
    return res.status(500).send('Internal server error');
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Backend server running on port ${PORT}`));
