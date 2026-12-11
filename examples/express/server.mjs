// sources: https://github.com/WebDecoy/node#express and #verify-your-first-detection
import express from 'express';
import { webdecoy } from '@webdecoy/express';
import { tripwire } from '@webdecoy/node';

const app = express();
app.use(webdecoy({ rules: [tripwire({ paths: ['/demo-decoy'] })] }));

app.get(['/', '/demo-decoy'], (req, res) => {
  res.json({ tripwire: req.webdecoyDecision?.deniedBy('tripwire') ?? false });
});

app.listen(3000, '127.0.0.1');
