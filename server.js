require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const admin = require('firebase-admin');

app.use(cors());
const app = express();
const PORT = process.env.PORT || 3000;
app.get('/', (req, res) =>

res.sendFile(__dirname + '/index.html'));

app.get('/health', (req, res) => {
  res.status(200).send('OK');
});

app.post(
  '/obpay/webhook',
  express.json(),
  (req, res) => {
    console.log(
      'Webhook received:',
      req.body
    );
    res.sendStatus(200);
  }
);


// Initialize Firebase Admin once
if (!admin.apps.length) {
  const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (rawServiceAccount) {
    const serviceAccount = JSON.parse(rawServiceAccount);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
      databaseURL: process.env.DATABASE_URL || undefined,
    });
  } else {
    admin.initializeApp();
  }
}

const db = admin.firestore();

const obipayClient = axios.create({
  baseURL: process.env.OBIPAY_API_URL,
  timeout: 15000,
  headers: {
    Authorization: `Bearer ${process.env.OBIPAY_API_KEY}`,
    'Content-Type': 'application/json',
  },
});

function verifyWebhookSignature(rawBodyBuffer, signatureHeader, secret) {
  if (!secret || !signatureHeader || !rawBodyBuffer) return false;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(rawBodyBuffer)
    .digest('hex');

  const provided = String(signatureHeader).replace(/^sha256=/i, '').trim();
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');

  if (expectedBuf.length !== providedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

// Webhook MUST read raw bytes before express.json() so HMAC matches the exact wire payload
app.post(
  '/webhooks/obipay',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    const signature = req.header('x-obipay-signature') || req.header('x-signature');
    const isValid = verifyWebhookSignature(
      req.body,
      signature,
      process.env.OBIPAY_WEBHOOK_SECRET
    );

    if (!isValid) {
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }

    let event;
    try {
      event = JSON.parse(req.body.toString('utf8'));
    } catch {
      return res.status(400).json({ error: 'Invalid JSON payload' });
    }

    const eventId = event.id || event.event_id;
    const reference = event.reference || event.data?.reference;
    const status = event.status || event.data?.status;

    try {
      if (eventId) {
        const eventRef = db.collection('obipay_events').doc(String(eventId));
        const existing = await eventRef.get();
        if (existing.exists) {
          return res.status(200).json({ received: true, duplicate: true });
        }
        await eventRef.set({
          type: event.type || 'payment.update',
          reference: reference || null,
          status: status || null,
          receivedAt: admin.firestore.FieldValue.serverTimestamp(),
        });
      }

      if (reference) {
        await db
          .collection('payments')
          .doc(String(reference))
          .set(
            {
              status: status || 'unknown',
              rawEvent: event,
              updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            },
            { merge: true }
          );
      }

      return res.status(200).json({ received: true });
    } catch (err) {
      console.error('Webhook processing error:', err.message);
      return res.status(500).json({ error: 'Failed to persist webhook event' });
    }
  }
);

app.use(cors());
app.use(express.json());

app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'obipay-backend' });
});

app.post('/api/initiate-payment', async (req, res) => {
  const { uid, plan, phone, contactName, method, currency = 'UGX' } = req.body;
  const prices = { pro: 50, bronze: 100, platinum: 250 };
  const amount = prices[String(plan || 'bronze').toLowerCase()] || 100;
  const partnerReference = `OBIPAY-${Date.now()}`;

  if (!phone) {
    return res.status(400).json({ status: 'error', message: 'phone is required' });
  }

  try {
    const response = await obipayClient.post('/collections', {
      amount,
      currency,
      phone,
      mno: process.env.PARTNER_PAYOUT_MNO || 'MTN',
      reference: partnerReference,
      metadata: { uid, plan, contactName, method },
    });

    await db.collection('payments').doc(partnerReference).set(
      {
        reference: partnerReference,
        userId: uid || null,
        plan: plan || 'bronze',
        amount,
        currency,
        phone,
        contactName: contactName || null,
        method: method || 'phone',
        mno: process.env.PARTNER_PAYOUT_MNO || 'MTN',
        status: 'pending',
        providerResponse: response.data,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    return res.status(200).json({
      status: 'success',
      partnerReference,
      provider: response.data,
    });
  } catch (err) {
    const status = err.response?.status || 502;
    return res.status(status).json({
      status: 'error',
      message: err.response?.data?.message || err.message || 'ObiPay collection failed',
      details: err.response?.data || err.message,
    });
  }
});

app.post('/api/payouts', async (req, res) => {
  const {
    amount,
    currency = 'UGX',
    phone = process.env.PARTNER_PAYOUT_PHONE,
    mno = process.env.PARTNER_PAYOUT_MNO || 'MTN',
    reference,
  } = req.body;

  if (!amount || !phone || !reference) {
    return res.status(400).json({ error: 'amount, phone, and reference are required' });
  }

  try {
    const response = await obipayClient.post('/payouts', {
      amount,
      currency,
      phone,
      mno,
      reference,
    });

    await db.collection('payouts').doc(String(reference)).set(
      {
        reference: String(reference),
        amount,
        currency,
        phone,
        mno,
        status: 'initiated',
        providerResponse: response.data,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    return res.status(200).json({ reference, provider: response.data });
  } catch (err) {
    const status = err.response?.status || 502;
    return res.status(status).json({
      error: 'ObiPay payout failed',
      details: err.response?.data || err.message,
    });
  }
});

app.listen(PORT, () => {
  console.log(`ObiPay backend listening on port ${PORT}`);
});
