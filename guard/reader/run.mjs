import { screen } from './provider.mjs';
try {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 40000) throw Error();
  }
  const { text, task } = JSON.parse(input);
  if (
    typeof text !== 'string' ||
    !text.trim() ||
    text.length > 6000 ||
    !['date', 'invoice', 'summary'].includes(task)
  )
    throw Error();
  process.stdout.write(JSON.stringify(await screen(text, task)));
} catch {
  process.exitCode = 1;
}
