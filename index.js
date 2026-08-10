require("dotenv").config();
const { pool } = require("./db");
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const app = express();
const port = process.env.PORT || 7000;

app.get("/list", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM users");
    res.json(rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});
//http://localhost:7000/list/2
app.get("/list/:id", async (req, res) => {
  const { id } = req.params;
  console.log("id = " + id);
  console.log("params = " + JSON.stringify(req.params));
  try {
    const [rows] = await pool.query("SELECT * FROM users WHERE id = ?", [id]);
    if (rows.length === 0) {
      return res.status(404).json({ error: "User not found" });
    }
    res.json(rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  console.log("authHeader = " + authHeader);
  const token = authHeader && authHeader.split(" ")[1];
  console.log("token = " + token);
  if (!token) {
    return res.status(401).json({ error: "ต้องมี token" });
  }
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
       console.log("err = " + err.name + ", message = " + err.message );
      return res.status(403).json({ error: "Invalid or expired token" });
    }
    req.user = user;
    next();
  });
}   
app.get("/profile", authenticateToken, (req, res) => {
   console.log("req.user = " + JSON.stringify(req.user));
  res.json({ message: "ข้อมูลผู้ใช้", user: req.user });
});

app.get("/login", async (req, res) => {
  //http://localhost:7000/login?username=admin&password=123456
  const [username, password] = [req.query.username, req.query.password];
  console.log("username = " + username);
  try {
    //check username and password in database
    const [rows] = await pool.query("SELECT * FROM users WHERE username = ?", [
      username,
    ]);
    console.log("rows = " + JSON.stringify(rows));
    console.log("rows.length = " + rows.length);

    if (rows.length === 0) {
      return res.status(401).json({ error: "ไม่มี username " });
    }
    const user = rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ error: "รหัสผ่านไม่ถูกต้อง" });
    }
    // Generate JWT token
    const payload = { id: user.id, username: user.username };
    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRES_IN,
    });
    res.json({ message: "Login Success", user: rows[0], token: token });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get("/about", (req, res) => {
  //http://localhost:7000/about
  res.send("About Page");
});
app.get("/contact", (req, res) => {
  //http://localhost:7000/contact
  res.send("Contact Page");
});
app.get("/listusers", (req, res) => {
  //http://localhost:7000/listusers
  const age = parseInt(req.query.age);
  console.log(age * 2);
  res.send({
    age: age * 2,
    status: "success",
    message: "List of users",
  });
});
app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
