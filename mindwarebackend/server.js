import express from "express";
import pkg from "pg";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";

const { Pool } = pkg;
const app = express();
const PORT = 5000;

// Secret key for JWT
const JWT_SECRET = "2ef7b5b25af2bfa25847eef735f9be13c00ab3c2b5f5fafd4ee95de358edbb7c113918751a62333fc82bd3c5ab7f6fd03";

// Middleware
app.use(cors());
app.use(express.json());

// PostgreSQL Connection
const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "mindware_pos",
  password: "Admin@1234",
  port: 5432,
});


/* =============================
   AUTH ROUTES
============================= */

// Register
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // check if user already exists
    const userExists = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
    if (userExists.rows.length > 0) {
      return res.status(400).json({ error: "User already exists" });
    }

    // hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // ✅ let Postgres handle role default
  const newUser = await pool.query(
  "INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email, role",
  [name, email, hashedPassword]
);


    res.json({ message: "User registered successfully", user: newUser.rows[0] });
  } catch (err) {
    console.error(err.message);
    res.status(500).json({ error: "Server error" });
  }
});


// Login
app.post("/api/userlogin", async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    if (result.rows.length === 0) return res.status(400).json({ error: "User not found" });

    const user = result.rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ error: "Invalid password" });

    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: "1h" });
    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    console.error("Login error:", err.message);
    res.status(500).json({ error: "Login failed" });
  }
});

// Protected route example
app.get("/api/protected", (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "No token" });

  const token = authHeader.split(" ")[1];
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ error: "Invalid token" });
    res.json({ message: "Protected data", user: decoded });
  });
});

// Get all users (Admin only)
app.get("/admin/users", async (req, res) => {
  try {
    const users = await pool.query("SELECT id, name, email, role FROM users");
    res.json(users.rows);
  } catch (err) {
    console.error(err.message);
    res.status(500).send("Server error");
  }
});

app.delete("/admin/users/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const result = await pool.query(
      "DELETE FROM users WHERE id = $1 RETURNING *",
      [id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: "User not found" });
    }

    res.json({ message: "User deleted successfully", user: result.rows[0] });
  } catch (err) {
    console.error(err.message);
    res.status(500).json({ error: "Server error" });
  }
});



// -------------------- AUTH --------------------
// Demo login (later replace with users table)
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  // Hardcoded admin user
  const demoUser = { 
    id: 1, 
    username: "admin", 
    role: "admin", 
    passwordHash: bcrypt.hashSync("admin123", 10) 
  };

  if (username !== demoUser.username) {
    return res.status(400).json({ error: "Invalid username" });
  }

  const validPass = await bcrypt.compare(password, demoUser.passwordHash);
  if (!validPass) {
    return res.status(400).json({ error: "Invalid password" });
  }

  // Generate token with role
  const token = jwt.sign(
    { id: demoUser.id, username: demoUser.username, role: demoUser.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ message: "Login successful", token });
});


// Middleware to protect routes
function verifyAdmin(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Token missing" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== "admin") {
      return res.status(403).json({ error: "Admins only!" });
    }
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(403).json({ error: "Invalid or expired token" });
  }
}


// -------------------- ROOT --------------------
app.get("/", (req, res) => {
  res.send("Mindware POS Backend is running 🚀");
});



// Protected route
app.get("/api/protected", verifyToken, (req, res) => {
  res.json({
    message: "This is a protected route 🚀",
    user: req.user, // comes from JWT
  });
});

app.get("/api/admin/dashboard", verifyAdmin, (req, res) => {
  res.json({
    message: "Welcome Admin 🚀",
    user: req.user
  });
});


// -------------------- FEATURES --------------------
app.get("/api/features", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM features ORDER BY id DESC");
    res.json(result.rows);
  } catch (err) {
    res.status(500).send("Error fetching features");
  }
});

app.post("/api/features", verifyToken, async (req, res) => {
  const { title, description } = req.body;
  if (!title || !description) {
    return res.status(400).json({ error: "Title and Description are required" });
  }
  try {
    const result = await pool.query(
      "INSERT INTO features (title, description) VALUES ($1, $2) RETURNING *",
      [title, description]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error adding feature" });
  }
});

app.put("/api/features/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { title, description } = req.body;
  try {
    const result = await pool.query(
      "UPDATE features SET title = $1, description = $2 WHERE id = $3 RETURNING *",
      [title, description, id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Feature not found" });
    res.json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error updating feature" });
  }
});

app.delete("/api/features/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("DELETE FROM features WHERE id = $1 RETURNING *", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Feature not found" });
    res.json({ message: `Feature ${id} deleted ✅` });
  } catch {
    res.status(500).json({ error: "Error deleting feature" });
  }
});

// -------------------- INDUSTRIES --------------------
app.get("/api/industries", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM industries ORDER BY id DESC");
    res.json(result.rows);
  } catch {
    res.status(500).send("Error fetching industries");
  }
});

app.post("/api/industries", verifyToken, async (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ error: "Industry name is required" });

  try {
    const result = await pool.query(
      "INSERT INTO industries (name) VALUES ($1) RETURNING *",
      [name]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error adding industry" });
  }
});

app.put("/api/industries/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { name } = req.body;
  try {
    const result = await pool.query(
      "UPDATE industries SET name = $1 WHERE id = $2 RETURNING *",
      [name, id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Industry not found" });
    res.json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error updating industry" });
  }
});

app.delete("/api/industries/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("DELETE FROM industries WHERE id = $1 RETURNING *", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Industry not found" });
    res.json({ message: `Industry ${id} deleted ✅` });
  } catch {
    res.status(500).json({ error: "Error deleting industry" });
  }
});

// -------------------- TESTIMONIALS --------------------
// -------------------- TESTIMONIALS --------------------

// Fetch all testimonials
app.get("/api/testimonials", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM testimonials ORDER BY id DESC");
    res.json(result.rows);
  } catch {
    res.status(500).send("Error fetching testimonials");
  }
});

// Public - customer can submit feedback
app.post("/api/public/testimonials", async (req, res) => {
  const { client_name, feedback } = req.body;
  if (!client_name || !feedback) {
    return res.status(400).json({ error: "Client name and feedback are required" });
  }

  try {
    const result = await pool.query(
      "INSERT INTO testimonials (client_name, feedback) VALUES ($1, $2) RETURNING *",
      [client_name, feedback]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error adding testimonial" });
  }
});



// Add new testimonial (Admin only)
app.post("/api/testimonials", verifyToken, async (req, res) => {
  const { client_name, feedback } = req.body;
  if (!client_name || !feedback) {
    return res.status(400).json({ error: "Client name and feedback are required" });
  }

  try {
    const result = await pool.query(
      "INSERT INTO testimonials (client_name, feedback) VALUES ($1, $2) RETURNING *",
      [client_name, feedback]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error adding testimonial" });
  }
});

// Update testimonial
app.put("/api/testimonials/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { client_name, feedback } = req.body;

  try {
    const result = await pool.query(
      "UPDATE testimonials SET client_name = $1, feedback = $2 WHERE id = $3 RETURNING *",
      [client_name, feedback, id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Testimonial not found" });
    res.json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error updating testimonial" });
  }
});

// Delete testimonial
app.delete("/api/testimonials/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("DELETE FROM testimonials WHERE id = $1 RETURNING *", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Testimonial not found" });
    res.json({ message: `Testimonial ${id} deleted ✅` });
  } catch {
    res.status(500).json({ error: "Error deleting testimonial" });
  }
});


// -------------------- DEMO VIDEOS --------------------
app.get("/api/demo_videos", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM demo_videos ORDER BY id DESC");
    res.json(result.rows);
  } catch {
    res.status(500).send("Error fetching demo videos");
  }
});

app.post("/api/demo_videos", verifyToken, async (req, res) => {
  const { title, url } = req.body;
  if (!title || !url) return res.status(400).json({ error: "Title and URL are required" });

  try {
    const result = await pool.query(
      "INSERT INTO demo_videos (title, url) VALUES ($1, $2) RETURNING *",
      [title, url]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error saving demo video" });
  }
});

app.put("/api/demo_videos/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { title, url } = req.body;
  if (!title || !url) return res.status(400).json({ error: "Title and URL are required" });

  try {
    const result = await pool.query(
      "UPDATE demo_videos SET title = $1, url = $2 WHERE id = $3 RETURNING *",
      [title, url, id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Video not found" });
    res.json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Database error" });
  }
});

app.delete("/api/demo_videos/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("DELETE FROM demo_videos WHERE id = $1 RETURNING *", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Demo video not found" });
    res.json({ message: `Demo video ${id} deleted ✅` });
  } catch {
    res.status(500).send("Error deleting demo video");
  }
});

// -------------------- DEMO REQUESTS --------------------
app.post("/api/demo_requests", async (req, res) => {
  const { name, email, phone, company, message } = req.body;
  if (!name || !company) return res.status(400).json({ error: "Name and Company are required" });
  if (!/^\d{10}$/.test(phone)) return res.status(400).json({ error: "Phone number must be exactly 10 digits" });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Invalid email format" });

  try {
    await pool.query(
      "INSERT INTO demo_requests (name, email, phone, company, message, status) VALUES ($1, $2, $3, $4, $5, $6)",
      [name, email, phone, company, message, "Pending"]
    );
    res.status(201).json({ message: "Demo request submitted successfully!" });
  } catch {
    res.status(500).json({ error: "Error saving demo request" });
  }
});

app.get("/api/demo_requests", verifyToken, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM demo_requests ORDER BY id DESC");
    res.json(result.rows);
  } catch {
    res.status(500).send("Error fetching demo requests");
  }
});

app.delete("/api/demo_requests/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query("DELETE FROM demo_requests WHERE id = $1 RETURNING *", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Demo request not found" });
    res.json({ message: `Demo request ${id} deleted ✅` });
  } catch {
    res.status(500).send("Error deleting demo request");
  }
});

app.put("/api/demo_requests/:id/status", verifyToken, async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;
  const allowedStatuses = ["Pending", "Approved", "Rejected"];
  if (!allowedStatuses.includes(status)) {
    return res.status(400).json({ error: "Invalid status value" });
  }

  try {
    const result = await pool.query(
      "UPDATE demo_requests SET status = $1 WHERE id = $2 RETURNING *",
      [status, id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Request not found" });
    res.json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Error updating status" });
  }
});

// -------------------- START SERVER --------------------
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});












// import express from "express";
// import pkg from "pg";
// import cors from "cors";

// const { Pool } = pkg;

// const app = express();
// const PORT = 5000;

// // Middleware
// app.use(cors());
// app.use(express.json()); // you don’t need body-parser in latest Express

// // PostgreSQL Connection
// const pool = new Pool({
//   user: "postgres",      // your postgres username
//   host: "localhost",
//   database: "mindware_pos",
//   password: "Admin@1234", // replace with your postgres password
//   port: 5432,
// });

// // Root route
// app.get("/", (req, res) => {
//   res.send("Mindware POS Backend is running 🚀");
// });



// // -------------------- FEATURES --------------------
// app.get("/api/features", async (req, res) => {
//   try {
//     const result = await pool.query("SELECT * FROM features ORDER BY id DESC");
//     res.json(result.rows);
//   } catch (err) {
//     console.error("Error fetching features:", err);
//     res.status(500).send("Error fetching features");
//   }
// });

// app.post("/api/features", async (req, res) => {
//   const { title, description } = req.body;
//   if (!title || !description) {
//     return res.status(400).json({ error: "Title and Description are required" });
//   }

//   try {
//     const result = await pool.query(
//       "INSERT INTO features (title, description) VALUES ($1, $2) RETURNING *",
//       [title, description]
//     );
//     res.status(201).json(result.rows[0]);
//   } catch (err) {
//     console.error("Error adding feature:", err);
//     res.status(500).json({ error: "Error adding feature" });
//   }
// });

// app.put("/api/features/:id", async (req, res) => {
//   const { id } = req.params;
//   const { title, description } = req.body;

//   try {
//     const result = await pool.query(
//       "UPDATE features SET title = $1, description = $2 WHERE id = $3 RETURNING *",
//       [title, description, id]
//     );
//     if (result.rowCount === 0) return res.status(404).json({ error: "Feature not found" });
//     res.json(result.rows[0]);
//   } catch (err) {
//     console.error("Error updating feature:", err);
//     res.status(500).json({ error: "Error updating feature" });
//   }
// });

// app.delete("/api/features/:id", async (req, res) => {
//   const { id } = req.params;
//   try {
//     const result = await pool.query("DELETE FROM features WHERE id = $1 RETURNING *", [id]);
//     if (result.rowCount === 0) return res.status(404).json({ error: "Feature not found" });
//     res.json({ message: `Feature ${id} deleted ✅` });
//   } catch (err) {
//     console.error("Error deleting feature:", err);
//     res.status(500).json({ error: "Error deleting feature" });
//   }
// });


// // -------------------- INDUSTRIES --------------------
// // -------------------- INDUSTRIES --------------------

// // Get all industries
// app.get("/api/industries", async (req, res) => {
//   try {
//     const result = await pool.query("SELECT * FROM industries ORDER BY id DESC");
//     res.json(result.rows);
//   } catch (err) {
//     console.error("Error fetching industries:", err);
//     res.status(500).send("Error fetching industries");
//   }
// });

// // Add new industry
// app.post("/api/industries", async (req, res) => {
//   const { name } = req.body;

//   if (!name) {
//     return res.status(400).json({ error: "Industry name is required" });
//   }

//   try {
//     const result = await pool.query(
//       "INSERT INTO industries (name) VALUES ($1) RETURNING *",
//       [name]
//     );
//     res.status(201).json(result.rows[0]);
//   } catch (err) {
//     console.error("Error adding industry:", err);
//     res.status(500).json({ error: "Error adding industry" });
//   }
// });

// // Update industry
// app.put("/api/industries/:id", async (req, res) => {
//   const { id } = req.params;
//   const { name } = req.body;

//   try {
//     const result = await pool.query(
//       "UPDATE industries SET name = $1 WHERE id = $2 RETURNING *",
//       [name, id]
//     );

//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Industry not found" });
//     }

//     res.json(result.rows[0]);
//   } catch (err) {
//     console.error("Error updating industry:", err);
//     res.status(500).json({ error: "Error updating industry" });
//   }
// });

// // Delete industry
// app.delete("/api/industries/:id", async (req, res) => {
//   const { id } = req.params;

//   try {
//     const result = await pool.query(
//       "DELETE FROM industries WHERE id = $1 RETURNING *",
//       [id]
//     );

//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Industry not found" });
//     }

//     res.json({ message: `Industry ${id} deleted ✅` });
//   } catch (err) {
//     console.error("Error deleting industry:", err);
//     res.status(500).json({ error: "Error deleting industry" });
//   }
// });


// // -------------------- TESTIMONIALS --------------------
// app.get("/api/testimonials", async (req, res) => {
//   try {
//     const result = await pool.query("SELECT * FROM testimonials ORDER BY id DESC");
//     res.json(result.rows);
//   } catch (err) {
//     console.error("Error fetching testimonials:", err);
//     res.status(500).send("Error fetching testimonials");
//   }
// });

// app.post("/api/testimonials", async (req, res) => {
//   const { name, company, message } = req.body;
//   if (!name || !message) {
//     return res.status(400).json({ error: "Name and Message are required" });
//   }

//   try {
//     const result = await pool.query(
//       "INSERT INTO testimonials (name, company, message) VALUES ($1, $2, $3) RETURNING *",
//       [name, company, message]
//     );
//     res.status(201).json(result.rows[0]);
//   } catch (err) {
//     console.error("Error adding testimonial:", err);
//     res.status(500).json({ error: "Error adding testimonial" });
//   }
// });

// app.put("/api/testimonials/:id", async (req, res) => {
//   const { id } = req.params;
//   const { name, company, message } = req.body;

//   try {
//     const result = await pool.query(
//       "UPDATE testimonials SET name = $1, company = $2, message = $3 WHERE id = $4 RETURNING *",
//       [name, company, message, id]
//     );
//     if (result.rowCount === 0) return res.status(404).json({ error: "Testimonial not found" });
//     res.json(result.rows[0]);
//   } catch (err) {
//     console.error("Error updating testimonial:", err);
//     res.status(500).json({ error: "Error updating testimonial" });
//   }
// });

// app.delete("/api/testimonials/:id", async (req, res) => {
//   const { id } = req.params;
//   try {
//     const result = await pool.query("DELETE FROM testimonials WHERE id = $1 RETURNING *", [id]);
//     if (result.rowCount === 0) return res.status(404).json({ error: "Testimonial not found" });
//     res.json({ message: `Testimonial ${id} deleted ✅` });
//   } catch (err) {
//     console.error("Error deleting testimonial:", err);
//     res.status(500).json({ error: "Error deleting testimonial" });
//   }
// });
// // -------------------- DEMO VIDEOS --------------------
// // -------------------- DEMO VIDEOS --------------------
// app.get("/api/demo_videos", async (req, res) => {
//   try {
//     const result = await pool.query("SELECT * FROM demo_videos ORDER BY id DESC");
//     res.json(result.rows);
//   } catch (err) {
//     console.error("Error fetching demo videos:", err);
//     res.status(500).send("Error fetching demo videos");
//   }
// });

// app.post("/api/demo_videos", async (req, res) => {
//   const { title, url } = req.body;
//   if (!title || !url) {
//     return res.status(400).json({ error: "Title and URL are required" });
//   }

//   try {
//     await pool.query("INSERT INTO demo_videos (title, url) VALUES ($1, $2)", [
//       title,
//       url,
//     ]);
//     res.status(201).json({ message: "Demo video added successfully!" });
//   } catch (err) {
//     console.error("Error saving demo video:", err);
//     res.status(500).json({ error: "Error saving demo video" });
//   }
// });

// // UPDATE a demo video
// // ✅ UPDATE a demo video (Postgres version)
// app.put("/api/demo_videos/:id", async (req, res) => {
//   const { id } = req.params;
//   const { title, url } = req.body;

//   if (!title || !url) {
//     return res.status(400).json({ error: "Title and URL are required" });
//   }

//   try {
//     const result = await pool.query(
//       "UPDATE demo_videos SET title = $1, url = $2 WHERE id = $3 RETURNING *",
//       [title, url, id]
//     );

//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Video not found" });
//     }

//     res.json({ message: "✅ Video updated successfully", video: result.rows[0] });
//   } catch (err) {
//     console.error("Error updating demo video:", err);
//     res.status(500).json({ error: "Database error" });
//   }
// });



// app.delete("/api/demo_videos/:id", async (req, res) => {
//   const { id } = req.params;
//   try {
//     const result = await pool.query("DELETE FROM demo_videos WHERE id = $1 RETURNING *", [id]);
//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Demo video not found" });
//     }
//     res.json({ message: `Demo video ${id} deleted ✅` });
//   } catch (err) {
//     console.error("Error deleting demo video:", err);
//     res.status(500).send("Error deleting demo video");
//   }
// });


// // -------------------- DEMO REQUESTS --------------------
// // Create a new demo request
// app.post("/api/demo_requests", async (req, res) => {
//   const { name, email, phone, company, message } = req.body;

//   // --- Basic Validation ---
//   if (!name || !company) {
//     return res.status(400).json({ error: "Name and Company are required" });
//   }
//   if (!/^\d{10}$/.test(phone)) {
//     return res.status(400).json({ error: "Phone number must be exactly 10 digits" });
//   }
//   if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
//     return res.status(400).json({ error: "Invalid email format" });
//   }

//   try {
//     await pool.query(
//       "INSERT INTO demo_requests (name, email, phone, company, message, status) VALUES ($1, $2, $3, $4, $5, $6)",
//       [name, email, phone, company, message, "Pending"] // default status
//     );
//     res.status(201).json({ message: "Demo request submitted successfully!" });
//   } catch (err) {
//     console.error("Error saving demo request:", err);
//     res.status(500).json({ error: "Error saving demo request" });
//   }
// });

// // Fetch all demo requests
// app.get("/api/demo_requests", async (req, res) => {
//   try {
//     const result = await pool.query("SELECT * FROM demo_requests ORDER BY id DESC");
//     res.json(result.rows);
//   } catch (err) {
//     console.error("Error fetching demo requests:", err);
//     res.status(500).send("Error fetching demo requests");
//   }
// });

// // Delete a demo request by ID
// app.delete("/api/demo_requests/:id", async (req, res) => {
//   const { id } = req.params;
//   try {
//     const result = await pool.query("DELETE FROM demo_requests WHERE id = $1 RETURNING *", [id]);
//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Demo request not found" });
//     }
//     res.json({ message: `Demo request ${id} deleted ✅` });
//   } catch (err) {
//     console.error("Error deleting demo request:", err);
//     res.status(500).send("Error deleting demo request");
//   }
// });

// // Update request status
// app.put("/api/demo_requests/:id/status", async (req, res) => {
//   const { id } = req.params;
//   const { status } = req.body;

//   const allowedStatuses = ["Pending", "Approved", "Rejected"];
//   if (!allowedStatuses.includes(status)) {
//     return res.status(400).json({ error: "Invalid status value" });
//   }

//   try {
//     const result = await pool.query(
//       "UPDATE demo_requests SET status = $1 WHERE id = $2 RETURNING *",
//       [status, id]
//     );
//     if (result.rowCount === 0) {
//       return res.status(404).json({ error: "Request not found" });
//     }
//     res.json(result.rows[0]);
//   } catch (err) {
//     console.error("Error updating status:", err);
//     res.status(500).json({ error: "Error updating status" });
//   }
// });


// // -------------------- START SERVER --------------------
// app.listen(PORT, () => {
//   console.log(`🚀 Server running on http://localhost:${PORT}`);
// });
