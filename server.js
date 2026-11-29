
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const multer = require("multer");
const rateLimit = require("express-rate-limit");
const { createClient } = require("@supabase/supabase-js");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

// Check required environment variables
if (!process.env.SUPABASE_URL ||
    !process.env.SUPABASE_SERVICE_ROLE_KEY) {
  throw new Error("Supabase environment variables are missing.");
}

// Server-only Supabase connection
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  }
);

// Security configuration
app.use(helmet());

const allowedOrigins = (process.env.ALLOWED_ORIGIN || "")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed"));
  }
}));

app.use(express.json({ limit: "20kb" }));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

const submissionLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

app.use("/api", apiLimiter);

// Parse the existing admission form's FormData.
// No document uploads are accepted.
const upload = multer({
  limits: { fields: 20, fieldSize: 10000 }
});

// Basic helpers
function clean(value) {
  return typeof value === "string" ? value.trim() : "";
}

function validPhone(value) {
  return /^[0-9+\-\s()]{7,20}$/.test(value);
}

function requiredFields(body, fields) {
  return fields.every(field => clean(body[field]).length > 0);
}

// Check administrator identity using Supabase Auth
async function requireAdmin(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({ error: "Login required." });
    }

    const { data, error } = await supabase.auth.getUser(token);

    if (error || !data.user) {
      return res.status(401).json({ error: "Invalid login." });
    }

    const { data: admin, error: adminError } = await supabase
      .from("admin_users")
      .select("user_id")
      .eq("user_id", data.user.id)
      .maybeSingle();

    if (adminError || !admin) {
      return res.status(403).json({ error: "Administrator access denied." });
    }

    req.admin = data.user;
    next();
  } catch (error) {
    console.error("Admin authentication error:", error.message);
    res.status(500).json({ error: "Authentication service unavailable." });
  }
}

// Test whether the server is running
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", service: "GPS Zaidi Colony School" });
});

// Submit admission application
app.post(
  "/api/admissions",
  submissionLimiter,
  upload.none(),
  async (req, res) => {
    try {
      const body = req.body;

      if (!requiredFields(body, [
        "student_name", "father_name", "dob",
        "gender", "class", "phone", "address"
      ])) {
        return res.status(400).json({
          error: "Please complete all required fields."
        });
      }

      if (!validPhone(body.phone)) {
        return res.status(400).json({ error: "Invalid phone number." });
      }

      if (!["Male", "Female"].includes(clean(body.gender))) {
        return res.status(400).json({ error: "Invalid gender." });
      }

      const classes = [
        "Nursery", "Prep", "Class 1", "Class 2",
        "Class 3", "Class 4", "Class 5"
      ];

      if (!classes.includes(clean(body.class))) {
        return res.status(400).json({ error: "Invalid class." });
      }

      const { data, error } = await supabase
        .from("admissions")
        .insert({
          student_name: clean(body.student_name),
          father_name: clean(body.father_name),
          dob: body.dob,
          gender: clean(body.gender),
          class: clean(body.class),
          phone: clean(body.phone),
          email: clean(body.email) || null,
          previous_school: clean(body.previous_school) || null,
          address: clean(body.address)
        })
        .select("reference")
        .single();

      if (error) throw error;

      res.status(201).json({
        message: "Admission application received.",
        reference: data.reference
      });
    } catch (error) {
      console.error("Admission error:", error.message);
      res.status(500).json({ error: "Could not submit application." });
    }
  }
);

// Submit school leaving certificate request
app.post(
  "/api/certificates",
  submissionLimiter,
  async (req, res) => {
    try {
      const body = req.body;

      if (!requiredFields(body, [
        "student_name", "father_name", "roll_number",
        "last_class", "phone", "reason"
      ])) {
        return res.status(400).json({
          error: "Please complete all required fields."
        });
      }

      if (!validPhone(body.phone)) {
        return res.status(400).json({ error: "Invalid phone number." });
      }

      const classes = [
        "Nursery", "Prep", "Class 1", "Class 2",
        "Class 3", "Class 4", "Class 5"
      ];

      if (!classes.includes(clean(body.last_class))) {
        return res.status(400).json({ error: "Invalid class." });
      }

      const { data, error } = await supabase
        .from("certificate_requests")
        .insert({
          student_name: clean(body.student_name),
          father_name: clean(body.father_name),
          roll_number: clean(body.roll_number),
          last_class: clean(body.last_class),
          leaving_date: clean(body.leaving_date) || null,
          phone: clean(body.phone),
          reason: clean(body.reason)
        })
        .select("reference")
        .single();

      if (error) throw error;

      res.status(201).json({
        message: "Certificate request received.",
        reference: data.reference
      });
    } catch (error) {
      console.error("Certificate request error:", error.message);
      res.status(500).json({ error: "Could not submit request." });
    }
  }
);

// Check application status using reference and registered phone
app.post("/api/track", async (req, res) => {
  try {
    const reference = clean(req.body.reference);
    const phone = clean(req.body.phone);

    if (!reference || !validPhone(phone)) {
      return res.status(400).json({ error: "Invalid details." });
    }

    const isAdmission = reference.startsWith("ADM-");
    const isCertificate = reference.startsWith("SLC-");

    if (!isAdmission && !isCertificate) {
      return res.status(404).json({ error: "Application not found." });
    }

    const table = isAdmission ? "admissions" : "certificate_requests";

    const { data, error } = await supabase
      .from(table)
      .select("reference,status")
      .eq("reference", reference)
      .eq("phone", phone)
      .maybeSingle();

    if (error) throw error;

    if (!data) {
      return res.status(404).json({ error: "Application not found." });
    }

    res.json({
      reference: data.reference,
      status: data.status
    });
  } catch (error) {
    console.error("Tracking error:", error.message);
    res.status(500).json({ error: "Could not check application status." });
  }
});

// Administrator: view admission applications
app.get("/api/admin/admissions", requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("admissions")
      .select("*")
      .order("created_at", { ascending: false })
      .limit(200);

    if (error) throw error;
    res.json(data);
  } catch (error) {
    console.error("Admin admissions error:", error.message);
    res.status(500).json({ error: "Could not load applications." });
  }
});

// Administrator: view certificate requests
app.get("/api/admin/certificates", requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("certificate_requests")
      .select("*")
      .order("created_at", { ascending: false })
      .limit(200);

    if (error) throw error;
    res.json(data);
  } catch (error) {
    console.error("Admin certificate error:", error.message);
    res.status(500).json({ error: "Could not load requests." });
  }
});

// Administrator: approve or reject admission
app.patch("/api/admin/admissions/:id", requireAdmin, async (req, res) => {
  try {
    const status = clean(req.body.status);

    if (!["approved", "rejected"].includes(status)) {
      return res.status(400).json({ error: "Invalid status." });
    }

    const { data, error } = await supabase
      .from("admissions")
      .update({
        status,
        admin_notes: clean(req.body.admin_notes) || null
      })
      .eq("id", req.params.id)
      .select("id,status")
      .single();

    if (error) throw error;
    res.json(data);
  } catch (error) {
    console.error("Admission update error:", error.message);
    res.status(500).json({ error: "Could not update application." });
  }
});

// Administrator: approve or reject certificate request
app.patch("/api/admin/certificates/:id", requireAdmin, async (req, res) => {
  try {
    const status = clean(req.body.status);

    if (!["approved", "rejected"].includes(status)) {
      return res.status(400).json({ error: "Invalid status." });
    }

    const update = {
      status,
      admin_notes: clean(req.body.admin_notes) || null,
      reviewed_at: new Date().toISOString()
    };

    if (status === "approved") {
      update.certificate_number = clean(req.body.certificate_number);

      if (!update.certificate_number) {
        return res.status(400).json({
          error: "Certificate number is required for approval."
        });
      }
    }

    const { data, error } = await supabase
      .from("certificate_requests")
      .update(update)
      .eq("id", req.params.id)
      .select("id,status,certificate_number")
      .single();

    if (error) throw error;
    res.json(data);
  } catch (error) {
    console.error("Certificate update error:", error.message);
    res.status(500).json({ error: "Could not update certificate request." });
  }
});

// Handle unexpected errors
app.use((err, req, res, next) => {
  console.error("Server error:", err.message);
  if (res.headersSent) return next(err);

  res.status(400).json({
    error: "The request could not be processed."
  });
});

app.listen(PORT, () => {
  console.log(`GPS Zaidi Colony School server running on port ${PORT}`);
});

