import { exitCode } from '../diagnostics.mjs';
import { screen } from './provider.mjs';
try {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 300000) throw Error();
  }
  const { text, task } = JSON.parse(input);
  if (
    typeof text !== 'string' ||
    !text.trim() ||
    text.length > 48000 ||
    !['screen', 'attachment-risk'].includes(task)
  )
    throw Error();
  process.stdout.write(JSON.stringify(await screen(text, task)));
} catch (error) {
  process.exitCode = exitCode(error);
}
