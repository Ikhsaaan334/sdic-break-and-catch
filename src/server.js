'use strict';

const { createApp } = require('./app');
const config = require('./config');

const server = createApp(config);

server.listen(config.port, () => {
  console.log(`Blog API listening on port ${config.port}`);
});

// Containers are stopped with SIGTERM; close cleanly instead of being killed after the timeout.
process.on('SIGTERM', () => server.close(() => process.exit(0)));
