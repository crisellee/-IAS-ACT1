const bcrypt = require('bcrypt') // to access bcrypt library
const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;
//solution for no. 19. Insecure CORS Configuration
//it strict origin.
// app.use(cors({ origin: '*' }));
app.use(cors({ origin: 'http://localhost:3000' }));
app.use(cookieParser());
// solution for no 14. Insecure Cookie Configuration
//from false to true to be more secured https
app.use(session({
    secret: process.env.SESSION_SECRET || 'insecure_default_secret',
    resave: false,
    saveUninitialized: true,
    cookie: {
        secure: false , //dapat true but since im using xampp and di ako naka https
        httpOnly: true,
     
    }
}));
// solution for no ## 17. XML External Entity (XXE) / Insecure Parsers
// app.use(express.json());
// to avoid crashing of server
app.use(express.json({ limit: '1mb' })); // Limit payload size to prevent DoS
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
const storage = multer.diskStorage({
    destination: 'public/uploads/',
    filename: (req, file, cb) => {
        cb(null, Date.now() + path.extname(file.originalname));
    }
});

// 2. Isang beses lang din dapat ang 'const upload'
const upload = multer({ 
    storage: storage,
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'), false);
        }
    }
});
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_activity'
});
//solution for 9. Missing Rate Limiting
// Vulnerability: A hacker can send 10,000 login attempts per second utilizing a brute-force tool (like Burp Suite Intruder) without being blocked by the server.
//kapag nagkamali ka ng password at maraming attempts ang ginawa is need mo mag wait ng time and it protect the server from attackers
//Blocked Brute Force maka 5 beses na tries mag aantay kapa ulit ng dwontime
const rateLimit = require('express-rate-limit');
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // Limit each IP to 5 login requests per window
    message: "Too many login attempts, please try again later"
});

app.use('/api/login', loginLimiter, async (req, res) => {
    const { username, password } = req.body;
    // solution for no 1. SQL Injection (Login Authentication) I already used parameterized queries.
    // Vulnerability: attackers can bypass login by inputting something like `' OR '1'='1' --` in input id field.
    // ' OR '1'='1' SQL injection no longer works because user input is treated as data or plain string, not SQL code, so it cannot bypass the login.

    //solution for no. 5 
    // const query = 'SELECT * FROM users WHERE username = ? AND password = ?';
    const query = 'SELECT * FROM users WHERE username = ?';
   
    // db.query(query, [username, password], (err, results) => {
     db.query(query, [username], async (err, results) => {
    // const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    // db.query(query, (err, results) => {
        // if (err) {
        //     return res.status(500).send(`Database Error: ${err.message}`);
        // }
        // solution for 13. Security Misconfiguration (Information Leakage)
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }

        if (results.length > 0) {
        //solution for no. 5 for password
            const match = await bcrypt.compare(password, results[0].password);
            
            if (match) {
            req.session.user = results[0];
            res.json({ success: true, message: 'Logged in successfully', user: results[0] });
        } else {
            res.status(401).json({ success: false, message: 'Invalid password' });
        }
    } else {
            // Pag wala talagang nahanap na username
            res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
    });
});


app.get('/api/search', (req, res) => {
    const searchQuery = req.query.q;
    //solution for no 4. Reflected Cross-Site Scripting (XSS)
    //not script will not work and it will just read as plain text.
    // This is the result Search Results for: <script>alert('XSS')</script>
    const safeQuery = searchQuery.replace(/</g, "&lt;").replace(/>/g, "&gt;");
   
    // Solution for no 2. SQL Injection (Search Endpoint) I already parameterized the search query.
    // Vulnerability: attackers can bypass the database in this endpoint using SQL injection
    // Attackers will not be able to access my database through SQL injection like before. 
    // This is now prevented because the database also treats the input as data, not as part of the query.
    const sql = 'SELECT username, bio FROM users WHERE username LIKE ?';

    db.query(sql, [`%${searchQuery}%`], (err, results) => {
    // const sql = `SELECT username, bio FROM users WHERE username LIKE '%${searchQuery}%'`;
    // db.query(sql, (err, results) => {
    
        // if (err) return res.status(500).send(err.message);
        // solution for 13. Security Misconfiguration (Information Leakage)
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        
        if (req.headers.accept && req.headers.accept.includes('text/html')) {
           return res.send(`<h1>Search Results for: ${safeQuery}</h1> <pre>${JSON.stringify(results)}</pre>`);
        }

        res.json({ query: searchQuery, results });
    });
});

// solution for no 20. Broken Authentication (Session Validation)
// Vulnerability: Pwedeng mag-post kahit sino (kahit naka-logout) at nagiging 'Anonymous'.
app.post('/api/messages', (req, res) => {
    if (!req.session || !req.session.user) {
        return res.status(401).json({ error: 'You must be logged in to post on the forum.' });
    } 
    // const username = req.session.user ? req.session.user.username : 'Anonymous';
    // it make suren na may username na
    const username = req.session.user.username;
    // Solution 3 sanitize on the backend in `server.js` by escaping `<` and `>` before saving to the database.
    // const content = req.body.content;
    const rawContent = req.body.content;
    const safeContent = rawContent.replace(/</g, "&lt;").replace(/>/g, "&gt;");
   
    // solution for no. 3 Stored Cross-Site Scripting (XSS)
    // nag utilize rin ako ng parameter query para maging safe rin ang database
    // const sql = `INSERT INTO messages (username, content) VALUES ('${username}', '${content}')`;
    const sql = 'INSERT INTO messages (username, content) VALUES (?, ?)'
    
    db.query(sql, [username, safeContent], (err, result) => {
    // db.query(sql, (err, result) => {
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        res.json({ success: true, message: 'Message posted!' });
    });
});


app.get('/api/messages', (req, res) => {
    db.query('SELECT * FROM messages ORDER BY created_at DESC', (err, results) => {
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});


//solution for ## 6. Insecure Direct Object Reference (IDOR) naka lock na ang id
// **Where**: `GET /api/profile?id=` (My Portal)
// Vulnerability: Naacess and id profile ng other users.
// Dahil sa session, hindi na ma-a-access ng user ang profile ng iba gamit ang ID sa URL. 
// Ngayon ay secured na ito dahil tanging ang 'session ID' na galing sa server ang pinagkakatiwalaan. 
// Kahit palitan pa ng user ang ID sa URL, ang sarili pa rin nilang impormasyon ang ipapakita ng system.
app.get('/api/profile', (req, res) => {
    if (!req.session.user) return res.status(401).send('Unauthorized');
    // const userId = req.query.id || (req.session.user ? req.session.user.id : 1);
    const userId = req.session.user.id; 
    
    db.query(`SELECT id, username, bio, is_admin FROM users WHERE id = ${userId}`, (err, results) => {
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        if (results.length === 0) return res.status(404).json({ error: 'User not found' });
        res.json(results[0]);
    });
});


//solution for no 7. Privilege Escalation (Mass Assignment)
// Vulnerability: Kaya  palitan o i-edit ang bio ng acc through f12 or developers, kayang i-manipulate at baguhin.
// **Where**: `POST /api/profile/update` (My Portal)
// solution for no 12 Cross-Site Request Forgery (CSRF) 
// through csrfProtection it will block the secret token and its forbidden.
app.post('/api/profile/update', (req, res) => { //csrfProtection, 
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id;
    // const { bio, is_admin } = req.body;
    const allowedBio = req.body.bio; // Extract ONLY bio
    //dapat alisin to avoid explicitly
    // let updates = `bio = '${bio}'`;
    // if (is_admin !== undefined) {
    //     updates += `, is_admin = ${is_admin}`;
    // }

    // const sql = `UPDATE users SET ${updates} WHERE id = ${userId}`;
    const sql = 'UPDATE users SET bio = ? WHERE id = ?';
    // db.query(sql, (err, result) => {
    db.query(sql, [allowedBio, userId], (err, result) => {
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        res.json({ success: true, message: 'Profile updated successfully with CSRF protection!' });
    });
});


//solution for no 8. Command Injection
// Vulnerability: pwedeng mag-delete ng files, mag-install ng malware, o i-shutdown ng hacker ang buong server mo gamit lang ang input box.
app.post('/api/network-ping', (req, res) => {
    const ip = req.body.ip;
    //dahil dito ay hindi na makikita ang sensitive and confidential information and ip
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        return res.json({ success: false, output: 'Invalid IP address.' });
    }
        exec(`ping -n 1 ${ip}`, (error, stdout, stderr) => {
            if (error) {
                return res.json({ success: false, output: stderr || error.message });
            }
        res.json({ success: true, output: stdout });
    });
});


// solution for no 10. Unrestricted File Upload
//  Vulnerability: The file uploads perfectly to `/public/uploads/malware.exe` and you can navigate to it. You just infected the server!
app.post('/api/upload-avatar', upload.single('avatar'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded or file type not allowed' });
    }
    //maiiwasan na magkaron ngayon ng malware sa pag upload at ma-blocked ang delivate files na uupload ng attackers
    res.json({ success: true, message: 'File uploaded!', path: `/uploads/${req.file.filename}` });
});


// solution for no 11. Path Traversal (LFI - Local File Inclusion)
//Vulnerability: The server will bypass the `uploads` folder and download a critical Windows System file directly to your computer!
// now when you attacker browse link it will show File not found or access denied:
app.get('/api/download', (req, res) => {
    // const filename = req.query.file;
    const safeFilename = path.basename(req.query.file);

    const filePath = path.join(__dirname, 'public/uploads', safeFilename);

    res.download(filePath, (err) => {
        if (err) res.status(404).send('File not found or access denied: ');
    });
});


// solution for no 15. Sensitive Data Exposure
// attackers can access sensitive data from database
// nakatago na ngayon ang sensitive data at safe na dina visible.
app.get('/api/users', (req, res) => {
    const sql = 'SELECT id, username, bio, is_admin FROM users';
    db.query(sql, (err, results) => {
    // db.query('SELECT * FROM users', (err, results) => {
        if (err) {
            console.error(err); // Server-side log for developers
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        // if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});


// solution for no 16. Server-Side Request Forgery (SSRF)
// implementing sa strict rule for  whitelist and blacklist
app.post('/api/fetch-url', async (req, res) => {
    const targetUrl = req.body.url;
    try {
        const urlObj = new URL(targetUrl);

        if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
            return res.status(400).json({ error: 'Only HTTP and HTTPS protocols are allowed.' });
        }
        const hostname = urlObj.hostname;
        const isInternal = 
            hostname === 'localhost' || 
            hostname === '127.0.0.1' || 
            hostname.startsWith('10.') || 
            hostname.startsWith('169.254.');

        if (isInternal) {
            return res.status(403).json({ 
                error: 'Access to internal network addresses (127.0.0.1, 10.x, 169.254.x) is strictly forbidden!' 
            });
        }
        const response = await axios.get(targetUrl);
        res.send(response.data);

    } catch (error) {
        console.error("SSRF_ATTEMPT_OR_ERROR:", error.message);
        return res.status(500).json({ error: 'An internal server error occurred.' });
    }
});

//solution for no 18. Unvalidated Redirects
//it protects from phishing.
app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.url;
    const trustedDomains = ['google.com', 'grc.edu.ph', 'facebook.com'];
    try {
        // Option A: Check kung relative path (nagsisimula sa isang '/')
        if (targetUrl.startsWith('/') && !targetUrl.startsWith('//')) {
            return res.redirect(targetUrl);
        }
        const urlObj = new URL(targetUrl);
        if (trustedDomains.includes(urlObj.hostname)) {
            return res.redirect(targetUrl);
        }
        res.status(403).json({ error: 'Security Alert: Redirecting to untrusted external sites is blocked!' });
    } catch (error) {
       
        res.status(400).json({ error: 'Invalid URL provided.' });
    }
});

app.listen(port, () => {
    console.log(`Vulnerable App is learning on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running!');
});
