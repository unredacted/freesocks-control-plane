// Cap v4 removed DISABLE_ERROR_LOGGING. Install the privacy boundary BEFORE
// importing any upstream code: exceptions can contain request data. Keep fixed
// severity notices, never arbitrary arguments, URLs, stack traces or IPs.
const notice = (level) => process.stderr.write(`[cap] ${level}: details suppressed for privacy\n`);
for (const level of ['log', 'info', 'debug', 'warn', 'error']) {
  console[level] = () => notice(level);
}
for (const event of ['uncaughtException', 'unhandledRejection']) {
  process.on(event, () => {
    notice('fatal');
    process.exit(1);
  });
}
// Cap calls home only through its update check and, from 4.1.1, its error
// reports (stack traces, version, instance id to updates.trycap.dev). Both
// stand down when this is off; patch.mjs (7) fails the build if that stops
// being true. Set here, not in compose, so no env file can turn them back on.
process.env.CAP_UPDATE_CHECK = 'off';
try {
  await import('../src/index.js');
} catch {
  notice('startup failed');
  process.exit(1);
}
