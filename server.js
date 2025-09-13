const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');  // Native crypto module

const app = express();

// CORS configuration
const allowedOrigins = ['https://localhost:3000', 'https://localhost:5000'];
app.use(cors({
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
}));

// Function to generate a random string
function generateRandomString(length) {
  return crypto.randomBytes(length).toString('base64');  // Generate base64 random string
}

// Security headers middleware
app.use((req, res, next) => {
    const nonce = generateRandomString(16);  // Generate a 16-byte random string

    res.locals.nonce = nonce;

    // Remove potentially sensitive headers
    res.removeHeader('Date');
    res.removeHeader('Last-Modified');
    res.removeHeader('X-Powered-By');  // Remove X-Powered-By header

    res.setHeader('X-Frame-Options', 'DENY');  // Prevent clickjacking
    res.setHeader('X-Content-Type-Options', 'nosniff');  // Prevent MIME type sniffing
    res.setHeader('Content-Security-Policy',
    `default-src 'self'; ` +  // Fallback for undefined resources
    `script-src 'self' 'nonce-${nonce}' https://localhost:3000; ` + // Allow scripts from same origin (localhost:3000)
    `style-src 'self' 'unsafe-inline' 'nonce-${nonce}'; ` + // Allow inline styles
    `img-src 'self' https://*.googleusercontent.com https://firebasestorage.googleapis.com; ` +
    `connect-src 'self' https://localhost:5000 https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firebase.googleapis.com https://firestore.googleapis.com wss://*.firebaseio.com wss://s-apse1a-nss-2003.asia-southeast1.firebasedatabase.app; ` +
    `frame-src https://s-apse1a-nss-2003.asia-southeast1.firebasedatabase.app; ` +
    `frame-ancestors 'none'; ` +
    `object-src 'none'; ` +  // No plugins or Flash
    `font-src 'self' https://fonts.gstatic.com; ` +  // Allow loading fonts from Google Fonts
    `base-uri 'self';`
  );

  // Add Strict-Transport-Security header (HSTS)
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');  // Enforce HTTPS for 2 years, include all subdomains, and enable preload

  next();
});

app.use((req, res, next) => {
  const forbiddenPaths = ['.git', '.hg', '.bzr', '._darcs', 'BitKeeper'];
  if (forbiddenPaths.some((path) => req.url.includes(path))) {
    return res.status(403).send('Forbidden');
  }
  next();
});

// Serve React app without ETag or Last-Modified to suppress timestamp headers
app.use(express.static(path.join(__dirname, 'build'), {
    dotfiles: 'ignore', // don't serve .env, .git, etc.
    etag: false,
    lastModified: false,
    setHeaders: (res) => {
        res.setHeader('Cache-Control', 'no-store');
    }
}));

app.disable('etag');
app.disable('x-powered-by');


// SPA fallback
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'build', 'index.html'));
});

// HTTPS options
const httpsOptions = {
  key: fs.readFileSync(path.join(__dirname, 'key.pem')),
  cert: fs.readFileSync(path.join(__dirname, 'cert.pem')),
};

// Start HTTPS server
const PORT = 3000;
https.createServer(httpsOptions, app).listen(PORT, () => {
  console.log(`✅ HTTPS server running at https://localhost:${PORT}`);
});
