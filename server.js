const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');
const axios = require('axios');
require('dotenv').config();

const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);


admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  databaseURL: process.env.DATABASE_URL
});

const db = admin.database();
const app = express();

app.use(cors());
app.use(express.json());
app.get('/', (req, res) =>

res.sendFile(__dirname + '/index.html'));

app.get('/health', (req, res) => {
  res.status(200).send('OK');
});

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

// 2. RukaPay Webhook -> Activate Account + Route Payout
app.post('/api/rukapay-webhook', async (req, res) => {
  const { transactionStatus, partnerReference, transactionId } = req.body;

  if (transactionStatus !== 'SUCCESS' || !partnerReference) {
    return res.status(200).send('Event acknowledged');
  }

  try {
    const usersSnapshot = await db.ref('users').once('value');
    let targetUid = null;
    let foundPaymentKey = null;
    let foundPayment = null;

    usersSnapshot.forEach((userSnap) => {
      const userData = userSnap.val() || {};
      const payments = userData.payments || {};

      Object.keys(payments).forEach((key) => {
        const pay = payments[key];
        if (
          pay.partnerReference === partnerReference ||
          `PARTNER-${pay.id}` === partnerReference
        ) {
          targetUid = userSnap.key;
          foundPaymentKey = key;
          foundPayment = pay;
        }
      });
    });

    if (!targetUid || !foundPaymentKey || !foundPayment) {
      return res.status(200).send('Payment record not found');
    }

    if (foundPayment.status === 'active') {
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

    // Forward collected UGX to your specified payout number
    if (process.env.PARTNER_PAYOUT_PHONE) {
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
      } catch (payoutErr) {
        console.error('Auto-payout failed:', payoutErr.response?.data || payoutErr.message);
      }
    }

    return res.status(200).send('Webhook processed');
  } catch (err) {
    console.error('Webhook error:', err);
    return res.status(500).send('Internal server error');
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Backend server running on port ${PORT}`));
