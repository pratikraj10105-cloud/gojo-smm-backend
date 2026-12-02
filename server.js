require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

const QRPAYMENTS_SECRET_KEY = (process.env.QRPAYMENTS_SECRET_KEY || "").trim();
const QRPAYMENTS_CREATE_ORDER_URL = (
  process.env.QRPAYMENTS_CREATE_ORDER_URL || "https://qrpayments.in/api/v1/orders"
).trim();
const WEBHOOK_SIGNING_SECRET = (process.env.WEBHOOK_SIGNING_SECRET || "").trim();

const ordersStore = new Map();

app.use(cors());
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString("utf8");
    },
  })
);

app.get("/", (_req, res) => {
  res.json({ ok: true, service: "Gojo SMM QRPayments Backend" });
});

app.post("/api/create-payment", async (req, res) => {
  try {
    const { order_id, amount, service, quantity, link, redirect_url } = req.body || {};
    const cleanOrderId = String(order_id || "").trim();
    const numericAmount = Number(amount);

    if (!cleanOrderId || !Number.isFinite(numericAmount) || numericAmount < 1) {
      return res.status(400).json({ ok: false, error: "Invalid order_id or amount" });
    }

    if (!QRPAYMENTS_SECRET_KEY) {
      return res.status(500).json({ ok: false, error: "QRPAYMENTS_SECRET_KEY not configured" });
    }

    ordersStore.set(cleanOrderId, {
      order_id: cleanOrderId,
      amount: numericAmount,
      service,
      quantity,
      link,
      status: "Pending",
      updated_at: new Date().toISOString(),
    });

    const response = await fetch(QRPAYMENTS_CREATE_ORDER_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${QRPAYMENTS_SECRET_KEY}`,
      },
      body: JSON.stringify({
        order_id: cleanOrderId,
        amount: Number(numericAmount.toFixed(2)),
        currency: "INR",
        remark: `${service || "SMM Order"} (${quantity || ""})`,
        redirect_url: redirect_url || "",
      }),
    });

    const data = await response.json().catch(() => ({}));
    const paymentUrl =
      data?.payment_url ||
      data?.checkout_url ||
      data?.url ||
      data?.data?.payment_url ||
      data?.data?.checkout_url ||
      data?.data?.url;

    if (!response.ok || !paymentUrl) {
      return res.status(502).json({
        ok: false,
        error:
          data?.error?.message ||
          data?.message ||
          data?.error ||
          "Failed to get payment_url from QRPayments",
        details: data,
      });
    }

    return res.json({
      ok: true,
      order_id: cleanOrderId,
      payment_url: paymentUrl,
    });
  } catch (err) {
    console.error("Create payment error:", err);
    return res.status(500).json({ ok: false, error: "Internal server error" });
  }
});

app.post("/api/qrpayments-webhook", (req, res) => {
  try {
    const event = req.header("X-UPI-Event") || "";
    const timestamp = req.header("X-UPI-Timestamp") || "";
    const signature = req.header("X-UPI-Signature") || "";

    if (WEBHOOK_SIGNING_SECRET) {
      if (!timestamp || !signature || !req.rawBody) {
        return res.status(401).json({ ok: false, error: "Missing webhook signature headers" });
      }

      const signedPayload = `${timestamp}.${req.rawBody}`;
      const expectedHex = crypto
        .createHmac("sha256", WEBHOOK_SIGNING_SECRET)
        .update(signedPayload)
        .digest("hex");

      const receivedHex = signature.startsWith("sha256=") ? signature.slice(7) : signature;

      const a = Buffer.from(expectedHex, "utf8");
      const b = Buffer.from(receivedHex, "utf8");
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
      }
    }

    const payload = req.body || {};
    const orderId =
      payload?.order_id ||
      payload?.data?.order_id ||
      payload?.payment?.order_id ||
      payload?.reference;

    if (orderId && ordersStore.has(orderId)) {
      const current = ordersStore.get(orderId);
      if (event === "payment.success") {
        current.status = "Paid (Auto-Verified)";
      } else if (event === "payment.failed" || event === "payment.expired") {
        current.status = "Failed";
      } else if (event === "payment.pending") {
        current.status = "Pending UTR Verification";
      }
      current.updated_at = new Date().toISOString();
      ordersStore.set(orderId, current);
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error("Webhook error:", err);
    return res.status(500).json({ ok: false, error: "Webhook processing error" });
  }
});

app.get("/api/order-status/:orderId", (req, res) => {
  const order = ordersStore.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }
  return res.json({ ok: true, order });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
