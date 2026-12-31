require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const admin = require('firebase-admin');

const app = express();
const PORT = process.env.PORT || 3000;
const OBPAY_BASE_URL = 'https://obpay.online/api/public/v1';
const USD_TO_UGX = 3850;
const PLAN_PRICES_USD = { pro: 50, bronze: 100, platinum: 250 };
const DATABASE_URL =
  process.env.DATABASE_URL ||
  'https://vee-fxx-default-rtdb.europe-west1.firebasedatabase.app';
const WEBHOOK_URL =
  process.env.OBPAY_CALLBACK_URL ||
  process.env.OBIPAY_CALLBACK_URL ||
  'https://syncbeats.space/obpay/webhook';

app.use(cors());

if (!admin.apps.length) {
  const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT;
  const options = { databaseURL: DATABASE_URL };

  if (rawServiceAccount) {
    options.credential = admin.credential.cert(JSON.parse(rawServiceAccount));
  }

  admin.initializeApp(options);
}

const db = admin.firestore();
const realtimeDb = admin.database();
const obpayClient = axios.create({
  baseURL: OBPAY_BASE_URL,
  timeout: 25000,
  headers: { 'Content-Type': 'application/json' },
});

function providerHeaders() {
  const apiKey = process.env.OBPAY_SECRET_KEY || process.env.OBIPAY_API_KEY;
  if (!apiKey) {
    const error = new Error('Payment provider credentials are not configured');
    error.status = 503;
    throw error;
  }
  return { Authorization: `Bearer ${apiKey}` };
}

function verifyWebhookSignature(rawBody, signature, secret) {
  if (!secret || !Buffer.isBuffer(rawBody) || !/^[0-9a-f]{64}$/i.test(signature || '')) {
    return false;
  }

  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest();
  const provided = Buffer.from(signature, 'hex');
  return provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
}

function normalizeUgandaPhone(value) {
  const digits = String(value || '').replace(/\D/g, '');
  const normalized = digits.startsWith('0') ? `256${digits.slice(1)}` : digits;
  return /^2567\d{8}$/.test(normalized) ? normalized : null;
}

function getCollectionCooldownExpiry(providerResponse, now = Date.now()) {
  const value = providerResponse?.blocked_until;
  const timestamp =
    typeof value === 'number'
      ? value < 1e12
        ? value * 1000
        : value
      : Date.parse(value);

  if (Number.isFinite(timestamp) && timestamp > now) {
    return new Date(timestamp);
  }
  return new Date(now + 24 * 60 * 60 * 1000);
}

function isValidReference(reference) {
  return (
    typeof reference === 'string' &&
    reference.length <= 40 &&
    /^[A-Za-z0-9._:-]+$/.test(reference)
  );
}

function getErrorMessage(error) {
  return (
    error.response?.data?.error ||
    error.response?.data?.message ||
    error.message ||
    'Payment provider request failed'
  );
}

async function authenticateUser(req, res, requireAdmin = false) {
  const authorization = req.get('authorization') || '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    res.status(401).json({ error: 'Authentication is required' });
    return null;
  }

  try {
    const user = await admin.auth().verifyIdToken(match[1]);
    if (requireAdmin && user.admin !== true) {
      res.status(403).json({ error: 'Administrator access is required' });
      return null;
    }
    return user;
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication token' });
    return null;
  }
}

function paymentHistoryEntry(payment, status, providerData) {
  const createdAt = payment.createdAt?.toDate
    ? payment.createdAt.toDate().toISOString()
    : payment.createdAt instanceof Date
      ? payment.createdAt.toISOString()
      : payment.createdAt || new Date().toISOString();

  return {
    plan: payment.plan,
    reason: payment.plan,
    usdAmount: payment.usdAmount,
    ugxAmount: payment.amount,
    amount: payment.amount,
    currency: payment.currency,
    date: createdAt,
    status,
    method: payment.method || 'phone',
    senderIdentifier: payment.phone,
    contactName: payment.contactName,
    partnerReference: payment.reference,
    providerStatus: providerData?.status || status,
  };
}

async function updateRealtimePayment(payment, status, providerData) {
  if (!payment.userId) {
    throw new Error('Payment record is missing its user ID');
  }

  const userRef = realtimeDb.ref(`users/${payment.userId}`);
  const paymentPath = Buffer.from(payment.reference).toString('hex');
  const entry = paymentHistoryEntry(payment, status, providerData);
  const now = new Date();

  await userRef.transaction((user) => {
    const nextUser = user || {};
    nextUser.payments = nextUser.payments || {};
    const previous = nextUser.payments[paymentPath] || {};
    const effectiveStatus =
      previous.status === 'success' && status !== 'success' ? 'success' : status;
    const firstSuccess = effectiveStatus === 'success' && previous.status !== 'success';

    nextUser.payments[paymentPath] = { ...previous, ...entry, status: effectiveStatus };

    if (firstSuccess) {
      const currentRenewal = Date.parse(nextUser.renewalDate || '');
      const renewalBase = Number.isFinite(currentRenewal) && currentRenewal > now.getTime()
        ? currentRenewal
        : now.getTime();
      nextUser.plan = payment.plan;
      nextUser.status = 'active';
      nextUser.startedDate = nextUser.startedDate || now.toISOString();
      nextUser.renewalDate = new Date(renewalBase + 30 * 24 * 60 * 60 * 1000).toISOString();
    }

    return nextUser;
  });
}

async function getProviderTransaction(reference) {
  const response = await obpayClient.get(
    `/transactions/${encodeURIComponent(reference)}`,
    { headers: providerHeaders() }
  );
  const result = response.data;

  if (result?.success !== true || !result.data) {
    throw new Error(result?.error || 'Provider could not verify this payment yet');
  }
  return result.data;
}

async function verifyAndApplyPayment(reference, userId) {
  const paymentRef = db.collection('payments').doc(reference);
  const paymentSnapshot = await paymentRef.get();
  if (!paymentSnapshot.exists) {
    const error = new Error('Payment reference was not found');
    error.status = 404;
    throw error;
  }

  const payment = paymentSnapshot.data();
  if (userId && payment.userId !== userId) {
    const error = new Error('Payment reference was not found');
    error.status = 404;
    throw error;
  }

  if (
    ['success', 'failed'].includes(payment.status) &&
    payment.verifiedTransaction
  ) {
    await updateRealtimePayment(
      payment,
      payment.status,
      payment.verifiedTransaction
    );
    return { status: payment.status, provider: payment.verifiedTransaction };
  }

  const providerPayment = await getProviderTransaction(reference);
  const matches =
    providerPayment.reference === reference &&
    providerPayment.type === 'collection' &&
    Number(providerPayment.amount) === Number(payment.amount) &&
    String(providerPayment.currency).toUpperCase() === payment.currency;

  if (!matches) {
    throw new Error('Verified transaction does not match the saved payment');
  }

  const providerStatus = String(providerPayment.status || '').toLowerCase();
  if (!['pending', 'success', 'failed'].includes(providerStatus)) {
    throw new Error('Provider returned an unsupported payment status');
  }
  let status = providerStatus;
  await db.runTransaction(async (transaction) => {
    const currentSnapshot = await transaction.get(paymentRef);
    const currentPayment = currentSnapshot.data() || {};
    if (
      currentPayment.verifiedTransaction &&
      ['success', 'failed'].includes(currentPayment.status)
    ) {
      status = currentPayment.status;
    }
    transaction.set(
      paymentRef,
      {
        status,
        verifiedTransaction: providerPayment,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );
  });
  await updateRealtimePayment(payment, status, providerPayment);
  return { status, provider: providerPayment };
}

app.get('/', (req, res) => {
  res.sendFile(__dirname + '/index.html');
});

app.get('/health', (req, res) => {
  res.status(200).json({ ok: true, service: 'obpay-backend' });
});

app.get('/obpay/webhook', (req, res) => {
  res.status(200).json({
    ok: true,
    service: 'obpay-webhook',
    method: 'POST',
  });
});

app.get('/api/obpay/status', async (req, res) => {
  const user = await authenticateUser(req, res, true);
  if (!user) return;

  let headers;
  try {
    headers = providerHeaders();
  } catch (error) {
    return res.status(error.status || 503).json({
      ok: false,
      configured: false,
      message: 'ObPay API credentials are not configured on the backend.',
    });
  }

  try {
    const response = await obpayClient.get('/ping', { headers });
    const result = response.data || {};
    const live = result.success === true && result.data?.live === true;
    return res.status(live ? 200 : 502).json({
      ok: live,
      configured: true,
      authenticated: result.success === true,
      live,
      message: live
        ? 'ObPay accepted the configured API key as a live key.'
        : 'ObPay responded, but did not confirm a live API key.',
    });
  } catch (error) {
    const status = error.response?.status;
    return res.status(status === 401 || status === 403 ? 502 : 503).json({
      ok: false,
      configured: true,
      authenticated: false,
      message: status === 401 || status === 403
        ? 'ObPay rejected the configured API key. Check that the Render secret is the current live key.'
        : 'Could not verify the ObPay API key. Check provider availability and try again.',
    });
  }
});

const handleObpayWebhook = async (req, res) => {
  const signature = req.get('x-obpay-signature') || '';
  const secret = process.env.OBPAY_WEBHOOK_SECRET || process.env.OBIPAY_WEBHOOK_SECRET;

  if (!verifyWebhookSignature(req.body, signature, secret)) {
    return res.status(401).json({ error: 'Invalid webhook signature' });
  }

  let event;
  try {
    event = JSON.parse(req.body.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Invalid JSON payload' });
  }

  if (event.event === 'test.ping') {
    return res.sendStatus(204);
  }

  const reference = event.data?.reference;
  if (
    typeof reference !== 'string' ||
    !isValidReference(reference) ||
    !['collection', 'payout'].includes(event.data?.type)
  ) {
    return res.status(400).json({ error: 'Invalid payment webhook payload' });
  }

  const eventId = crypto.createHash('sha256').update(req.body).digest('hex');
  const eventRef = db.collection('obipay_events').doc(eventId);

  try {
    const existing = await eventRef.get();
    if (existing.data()?.processedAt) {
      return res.sendStatus(204);
    }

    await eventRef.set(
      {
        event: event.event || null,
        reference,
        receivedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    if (event.data.type === 'collection') {
      await verifyAndApplyPayment(reference);
    } else {
      const payoutRef = db.collection('payouts').doc(reference);
      const payoutSnapshot = await payoutRef.get();
      if (!payoutSnapshot.exists) {
        throw new Error('Payout reference was not found');
      }
      const payout = payoutSnapshot.data();
      const providerPayout = await getProviderTransaction(reference);
      if (
        providerPayout.reference !== reference ||
        providerPayout.type !== 'payout' ||
        Number(providerPayout.amount) !== Number(payout.amount) ||
        String(providerPayout.currency).toUpperCase() !== payout.currency
      ) {
        throw new Error('Verified payout does not match the saved payout');
      }
      await payoutRef.set(
        {
          status: providerPayout.status,
          verifiedTransaction: providerPayout,
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
    }

    await eventRef.set(
      { processedAt: admin.firestore.FieldValue.serverTimestamp() },
      { merge: true }
    );
    return res.sendStatus(204);
  } catch (error) {
    console.error('Webhook processing error:', error.message);
    return res.status(503).json({ error: 'Webhook processing will be retried' });
  }
};

const obpayWebhookBodyParser = express.raw({ type: 'application/json' });
app.post('/obpay/webhook', obpayWebhookBodyParser, handleObpayWebhook);
app.post(
  ['/webhooks/obpay', '/webhooks/obipay'],
  obpayWebhookBodyParser,
  handleObpayWebhook
);

app.use(express.json());

app.post('/api/initiate-payment', async (req, res) => {
  const user = await authenticateUser(req, res);
  if (!user) return;

  const plan = String(req.body.plan || '').toLowerCase();
  const phone = normalizeUgandaPhone(req.body.phone);
  const contactName = String(req.body.contactName || '').trim();
  const reference = req.body.reference;

  if (!Object.prototype.hasOwnProperty.call(PLAN_PRICES_USD, plan)) {
    return res.status(400).json({ status: 'error', message: 'A valid plan is required' });
  }
  if (!phone) {
    return res.status(400).json({
      status: 'error',
      message: 'Enter a valid Uganda mobile-money number',
    });
  }
  if (!contactName || contactName.length > 120) {
    return res.status(400).json({ status: 'error', message: 'A valid contact name is required' });
  }
  if (!isValidReference(reference)) {
    return res.status(400).json({ status: 'error', message: 'A valid payment reference is required' });
  }
  if (!Number.isSafeInteger(USD_TO_UGX) || USD_TO_UGX <= 0) {
    return res.status(503).json({ status: 'error', message: 'UGX conversion rate is not configured' });
  }
  try {
    providerHeaders();
  } catch (error) {
    return res.status(error.status || 503).json({ status: 'error', message: error.message });
  }

  const phoneCooldownRef = db
    .collection('paymentPhoneCooldowns')
    .doc(crypto.createHash('sha256').update(phone).digest('hex'));
  try {
    const cooldownSnapshot = await phoneCooldownRef.get();
    const blockedUntil = cooldownSnapshot.data()?.blockedUntil?.toDate?.();
    if (blockedUntil && blockedUntil.getTime() > Date.now()) {
      return res.status(429).json({
        status: 'error',
        code: 'collection_cooldown',
        blocked_until: blockedUntil.toISOString(),
        message: `ObPay has temporarily blocked collections to this number. Try again after ${blockedUntil.toISOString()}.`,
      });
    }
  } catch (error) {
    console.error('Could not check phone collection cooldown:', error.message);
    return res.status(503).json({
      status: 'error',
      message: "Could not verify this number's payment cooldown; no payment was submitted. Try again later.",
    });
  }

  const usdAmount = PLAN_PRICES_USD[plan];
  const amount = usdAmount * USD_TO_UGX;
  const paymentRef = db.collection('payments').doc(reference);
  const payment = {
    reference,
    userId: user.uid,
    plan,
    usdAmount,
    amount,
    currency: 'UGX',
    phone,
    contactName,
    method: 'phone',
    status: 'initiating',
    createdAt: new Date().toISOString(),
  };

  try {
    await paymentRef.create({
      ...payment,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
    });
  } catch (error) {
    if (error.code !== 6 && error.code !== 'already-exists') {
      console.error('Could not save payment intent:', error.message);
      return res.status(503).json({
        status: 'error',
        message: 'Could not save payment intent; no payment was submitted',
      });
    }

    const existingSnapshot = await paymentRef.get();
    const existing = existingSnapshot.data();
    if (
      !existing ||
      existing.userId !== user.uid ||
      existing.plan !== plan ||
      existing.phone !== phone
    ) {
      return res.status(409).json({ status: 'error', message: 'Payment reference already exists' });
    }
    if (existing.status === 'failed') {
      return res.status(409).json({
        status: 'error',
        message: 'This payment attempt failed. Start a new attempt with a new reference.',
      });
    }
    return res.status(existing.status === 'success' ? 200 : 202).json({
      status: existing.status === 'success' ? 'success' : 'pending',
      reference,
      partnerReference: reference,
      promptSent: false,
      message: 'This reference has already been submitted. Check its status; do not submit it again.',
    });
  }

  try {
    const response = await obpayClient.post(
      '/collect',
      {
        amount,
        currency: 'UGX',
        phone_number: phone,
        customer_name: contactName,
        customer_email: user.email || '',
        reference,
        callback_url: WEBHOOK_URL,
        description: `${plan.toUpperCase()} subscription`,
        metadata: { uid: user.uid, plan, usdAmount },
      },
      { headers: providerHeaders() }
    );

    const result = response.data || {};
    const providerPayment = result.data || {};
    if (result.success !== true) {
      const uncertain =
        response.status === 202 || result.submission_state === 'uncertain';
      const status = uncertain ? 'uncertain' : 'failed';
      await paymentRef.set(
        {
          status,
          providerError: result.error || 'Provider rejected the collection request',
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
      return res.status(uncertain ? 202 : 502).json({
        status: uncertain ? 'pending' : 'error',
        reference,
        partnerReference: reference,
        promptSent: false,
        message: result.error || 'Payment provider did not accept the request',
      });
    }

    const responseMatches =
      providerPayment.reference === reference &&
      Number(providerPayment.amount) === amount &&
      String(providerPayment.currency).toUpperCase() === 'UGX' &&
      providerPayment.type === 'collection';
    if (!responseMatches) {
      await paymentRef.set(
        {
          status: 'uncertain',
          providerResponse: result,
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
      return res.status(202).json({
        status: 'pending',
        reference,
        partnerReference: reference,
        promptSent: false,
        message: 'Payment submission needs verification. Do not submit it again.',
      });
    }

    const providerStatus = String(providerPayment.status || 'pending').toLowerCase();
    if (!['pending', 'success', 'failed'].includes(providerStatus)) {
      const status = providerStatus === 'pending' ? 'pending' : 'initiating';
      await paymentRef.set(
        {
          status: 'uncertain',
          providerResponse: result,
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
      return res.status(202).json({
        status: 'pending',
        reference,
        partnerReference: reference,
        promptSent: false,
        message: 'Payment status needs verification. Do not submit it again.',
      });
    }

    await paymentRef.set(
      {
        status,
        promptSent: providerPayment.prompt_sent === true,
        providerResponse: result,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    try {
      if (providerStatus === 'success' || providerStatus === 'failed') {
        await verifyAndApplyPayment(reference, user.uid);
      } else {
        await updateRealtimePayment(payment, status, providerPayment);
      }
    } catch (error) {
      console.error('Could not update Realtime Database payment record:', error.message);
    }

    return res.status(200).json({
      status: 'success',
      reference,
      partnerReference: reference,
      promptSent: providerPayment.prompt_sent === true,
      checkoutUrl: providerPayment.checkout_url || null,
      providerStatus: status,
    });
  } catch (error) {
    const providerResponse = error.response?.data;
    const collectionCooldown =
      error.response?.status === 409 &&
      providerResponse?.code === 'collection_cooldown';
    const cooldownDetails = [
      providerResponse?.blocked_until
        ? `Blocked until ${providerResponse.blocked_until}.`
        : '',
      providerResponse?.retry_after != null
        ? `Retry after: ${providerResponse.retry_after}.`
        : '',
    ].filter(Boolean).join(' ');
    const uncertain =
      !error.response ||
      (!collectionCooldown &&
        (error.response.status === 202 ||
          error.response.status === 409 ||
          error.response.status >= 500));
    const status = uncertain ? 'uncertain' : 'failed';

    try {
      await paymentRef.set(
        {
          status,
          providerError: getErrorMessage(error),
          providerResponse: providerResponse || null,
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
    } catch (persistError) {
      console.error('Could not record provider result:', persistError.message);
    }

    if (collectionCooldown) {
      const blockedUntil = getCollectionCooldownExpiry(providerResponse);
      try {
        await phoneCooldownRef.set({
          blockedUntil: admin.firestore.Timestamp.fromDate(blockedUntil),
          code: 'collection_cooldown',
          source: 'obpay',
          updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        });
      } catch (persistError) {
        console.error('Could not record phone collection cooldown:', persistError.message);
        return res.status(503).json({
          status: 'error',
          code: 'collection_cooldown',
          blocked_until: blockedUntil.toISOString(),
          message: `ObPay reports this number is temporarily blocked. Do not retry before ${blockedUntil.toISOString()}.`,
        });
      }
    }

    console.error('Collection request failed:', getErrorMessage(error));
    return res.status(uncertain ? 202 : error.response.status).json({
      status: uncertain ? 'pending' : 'error',
      reference,
      partnerReference: reference,
      promptSent: false,
      ...(collectionCooldown
        ? {
            code: providerResponse.code,
            retry_after: providerResponse.retry_after,
            blocked_until: providerResponse.blocked_until,
          }
        : {}),
      message: collectionCooldown
        ? `ObPay temporarily blocked collections to this number after repeated failed attempts. ${cooldownDetails}`.trim()
        : uncertain
          ? 'The payment outcome is unclear. Check this reference before trying again.'
          : getErrorMessage(error),
    });
  }
});

app.get('/api/payments/:reference', async (req, res) => {
  const user = await authenticateUser(req, res);
  if (!user) return;

  const reference = req.params.reference;
  if (!isValidReference(reference)) {
    return res.status(400).json({ error: 'Invalid payment reference' });
  }

  try {
    const result = await verifyAndApplyPayment(reference, user.uid);
    return res.status(200).json({ reference, status: result.status });
  } catch (error) {
    console.error('Payment status check failed:', error.message);
    return res.status(error.status || 502).json({
      error: error.status === 404
        ? error.message
        : 'Payment status is not confirmed yet; keep the original reference',
    });
  }
});

app.post('/api/payouts', async (req, res) => {
  const user = await authenticateUser(req, res, true);
  if (!user) return;

  const amount = Number(req.body.amount);
  const currency = String(req.body.currency || 'UGX').toUpperCase();
  const phone = normalizeUgandaPhone(
    req.body.phone_number || req.body.phone || process.env.PARTNER_PAYOUT_PHONE
  );
  const customerName = String(
    req.body.customer_name || process.env.PARTNER_PAYOUT_NAME || ''
  ).trim();
  const reference = req.body.reference;

  if (!Number.isSafeInteger(amount) || amount <= 0 || !phone || !customerName || !isValidReference(reference)) {
    return res.status(400).json({
      error: 'A positive whole amount, valid Uganda phone, customer name, and unique reference are required',
    });
  }
  if (currency !== 'UGX') {
    return res.status(400).json({ error: 'Only UGX payouts are supported by this integration' });
  }
  try {
    providerHeaders();
  } catch (error) {
    return res.status(error.status || 503).json({ error: error.message });
  }

  const payoutRef = db.collection('payouts').doc(reference);
  const payout = {
    reference,
    amount,
    currency,
    phone,
    customerName,
    status: 'initiating',
    createdAt: new Date().toISOString(),
  };

  try {
    await payoutRef.create({
      ...payout,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
    });
  } catch (error) {
    if (error.code === 6 || error.code === 'already-exists') {
      return res.status(409).json({ error: 'Payout reference already exists; check its status' });
    }
    console.error('Could not save payout intent:', error.message);
    return res.status(503).json({ error: 'Could not save payout intent; no payout was submitted' });
  }

  try {
    const response = await obpayClient.post(
      '/payouts',
      {
        amount,
        currency,
        phone_number: phone,
        customer_name: customerName,
        reference,
        callback_url: WEBHOOK_URL,
      },
      { headers: providerHeaders() }
    );

    const result = response.data || {};
    const providerPayout = result.data || {};
    if (
      result.success !== true ||
      providerPayout.reference !== reference ||
      providerPayout.type !== 'payout'
    ) {
      await payoutRef.set(
        { status: 'uncertain', providerResponse: result },
        { merge: true }
      );
      return res.status(202).json({
        reference,
        status: 'uncertain',
        message: result.error || 'Payout needs status verification; do not resubmit it',
      });
    }

    await payoutRef.set(
      {
        status: providerPayout.status || 'pending',
        providerResponse: result,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );
    return res.status(200).json({ reference, provider: result });
  } catch (error) {
    const uncertain =
      !error.response ||
      error.response.status === 202 ||
      error.response.status === 409 ||
      error.response.status >= 500;
    try {
      await payoutRef.set(
        { status: uncertain ? 'uncertain' : 'failed', providerError: getErrorMessage(error) },
        { merge: true }
      );
    } catch (persistError) {
      console.error('Could not record payout result:', persistError.message);
    }
    console.error('Payout request failed:', getErrorMessage(error));
    return res.status(uncertain ? 202 : error.response.status).json({
      reference,
      status: uncertain ? 'uncertain' : 'failed',
      message: uncertain
        ? 'Payout outcome is unclear; check the original reference before retrying'
        : getErrorMessage(error),
    });
  }
});

app.listen(PORT, () => {
  console.log(`ObPay backend listening on port ${PORT}`);
});
