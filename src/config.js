'use strict';

module.exports = {
  port: Number(process.env.PORT) || 3000,
  // The real value is injected at run time (GitHub environment secret in the pipeline), never stored in the code.
  adminToken: process.env.ADMIN_TOKEN || '',
};
