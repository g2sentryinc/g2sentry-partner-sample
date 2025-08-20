const express = require("express");
const crypto = require("crypto");
require("dotenv").config();

const app = express();

// Capture raw body exactly as sent, *in addition to* parsing JSON.
app.use(express.json({
  verify: (req, res, buf) => {
    // Save the raw body string (UTF-8) for HMAC verification.
    req.rawBody = buf.toString("utf8");
  }
}));

const PORT = process.env.PORT || 4000;
const SHARED_SECRET = process.env.SHARED_SECRET;
if (!SHARED_SECRET) {
  console.error("❌ Missing SHARED_SECRET in environment");
  process.exit(1);
}

function parseSignatureHeader(headerValue) {
  // Expected: "t=1692292194,s=<64-hex>"
  // Be tolerant to spaces after commas.
  const parts = headerValue.split(",").map(p => p.trim());
  const tPart = parts.find(p => p.startsWith("t="));
  const sPart = parts.find(p => p.startsWith("s="));
  if (!tPart || !sPart) return null;

  const t = tPart.slice(2);
  const s = sPart.slice(2);
  if (!t || !s) return null;
  return { t, s };
}

function verifyHmac(req) {
  const header = req.get("X-Signature");
  if (!header) {
    console.error("Missing X-Signature");
    return { ok: false, reason: "Missing signature header" };
  }

  const parsed = parseSignatureHeader(header);
  if (!parsed) {
    console.error("Bad X-Signature format:", header);
    return { ok: false, reason: "Invalid signature header format" };
  }

  const { t: timestamp, s: signatureHex } = parsed;

  // Build the exact string your Java code signed: "<timestamp>.<payload>"
  const rawBody = typeof req.rawBody === "string" ? req.rawBody : "";
  const toSign = `${timestamp}.${rawBody}`;

  const hmac = crypto.createHmac("sha256", SHARED_SECRET);
  hmac.update(toSign, "utf8");
  const expectedHex = hmac.digest("hex");

  // Ensure equal length before timingSafeEqual
  if (signatureHex.length !== expectedHex.length) {
    console.error("Signature length mismatch", { signature: signatureHex, expectedSignature: expectedHex });
    return { ok: false, reason: "Signature length mismatch" };
  }

  const ok = crypto.timingSafeEqual(
    Buffer.from(signatureHex, "hex"),
    Buffer.from(expectedHex, "hex")
  );

  if (!ok) {
    console.error("Signature mismatch", { signature: signatureHex, expectedSignature: expectedHex });
    return { ok: false, reason: "Invalid signature" };
  }

  // Optional anti-replay (5 min window)
  const now = Math.floor(Date.now() / 1000);
  const ts = parseInt(timestamp, 10);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > 300) {
    return { ok: false, reason: "Signature too old" };
  }

  return { ok: true };
}

app.post("/callback", (req, res) => {
  const result = verifyHmac(req);
  
  if (result.ok) {
    console.log("✅ Valid callback received:", req.body);
    return res.send("OK");
  } else {  
    return res.status(401).send(result.reason);
  }
});

app.listen(PORT, () => {
  console.log(`🚀 Listening on http://localhost:${PORT}`);
});
