import { appName, client } from './provider.mjs';
import { mkdirSync } from 'node:fs';
import { isAbsolute } from 'node:path';
try {
  const dir = process.env.GUARD_AI_DIR;
  if (!dir || !isAbsolute(dir) || !process.stderr.isTTY) throw Error();
  mkdirSync(dir, { mode: 0o700, recursive: true });
  const { models, credentials, mode } = client(process.env);
  if (mode !== 'chatgpt') throw Error();
  const signal = AbortSignal.timeout(1800000);
  await models.login(
    'openai',
    'oauth',
    {
      signal,
      notify(event) {
        if (event.type === 'auth_url' && new URL(event.url).origin === 'https://auth.openai.com')
          console.error(
            'Open in a browser on this host. Approve ChatGPT plan usage for Outlook Mail Reader.\n' +
              event.url
          );
      },
      prompt({ signal }) {
        return new Promise((_, reject) =>
          signal.addEventListener('abort', () => reject(Error()), { once: true })
        );
      },
    },
    { agentName: appName, getDeviceId: credentials.getDeviceId }
  );
  if (!(await credentials.read('openai'))) throw Error();
  console.error(
    'ChatGPT plan connected. Review usage and limits at https://chatgpt.com/#settings/Usage'
  );
} catch {
  console.error(
    'Reader sign-in failed. Use a private terminal, private GUARD_AI_DIR and free loopback port 1455.'
  );
  process.exitCode = 1;
}
