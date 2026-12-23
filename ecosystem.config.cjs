module.exports = {
  apps: [
    {
      name: 'braf-rp',
      script: 'dist/src/index.js',
      instances: 1,
      exec_mode: 'fork',
      autorestart: true,
      watch: false,
      max_memory_restart: '512M',
      restart_delay: 5000,
      exp_backoff_restart_delay: 1000,
      max_restarts: 50,
      env: {
        NODE_ENV: 'production',
        PORT: 3000,
      },
    },
  ],
};
