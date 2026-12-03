'use strict';

/**
 * Reads back one argument that web/lib/tools.cjs (startProgram) quotes for a Windows command line,
 * by the rules of CommandLineToArgvW and the C runtime: the word stands in double quotes, and a
 * backslash is literal except before a double quote, where 2n backslashes are n and the quote ends
 * the word, and 2n+1 are n followed by a literal quote. Anything else throws, so a test sees a
 * quoting it does not expect instead of a silently different word.
 */
function readWindowsArgument(quoted) {
  if (quoted.length < 2 || !quoted.startsWith('"') || !quoted.endsWith('"'))
    throw new Error(`not in double quotes: ${quoted}`);
  let word = '';
  let slashes = 0;
  for (const character of quoted.slice(1, -1)) {
    if (character === '\\') {
      slashes += 1;
      continue;
    }
    if (character === '"') {
      if (slashes % 2 === 0) throw new Error(`a double quote ends the word early: ${quoted}`);
      word += `${'\\'.repeat((slashes - 1) / 2)}"`;
    } else {
      word += '\\'.repeat(slashes) + character;
    }
    slashes = 0;
  }
  if (slashes % 2 === 1) throw new Error(`a backslash escapes the closing quote: ${quoted}`);
  return word + '\\'.repeat(slashes / 2);
}

/**
 * The words a Windows program reads from the part of its command line after the program name, by
 * the C runtime's rules: words end at an unquoted space or tab, double quotes group, a backslash
 * is literal except before a double quote (2n backslashes and a quote are n and a grouping quote,
 * 2n+1 are n and a literal quote), and "" inside quotes is a literal quote.
 */
function readWindowsCommandLine(line) {
  const words = [];
  let word = '';
  let started = false;
  let quoted = false;
  let slashes = 0;
  for (let at = 0; at < line.length; at += 1) {
    const character = line[at];
    if (character === '\\') {
      slashes += 1;
      started = true;
      continue;
    }
    if (character === '"') {
      word += '\\'.repeat(Math.floor(slashes / 2));
      if (slashes % 2 === 1) word += '"';
      else if (quoted && line[at + 1] === '"') {
        word += '"';
        at += 1;
      } else quoted = !quoted;
      slashes = 0;
      started = true;
      continue;
    }
    word += '\\'.repeat(slashes);
    slashes = 0;
    if ((character === ' ' || character === '\t') && !quoted) {
      if (started) words.push(word);
      word = '';
      started = false;
      continue;
    }
    word += character;
    started = true;
  }
  word += '\\'.repeat(slashes);
  if (started) words.push(word);
  return words;
}

/**
 * The arguments a recorded execFile call starts its program with: read back from the quoted words
 * when the tools pass a verbatim Windows command line, otherwise the arguments as recorded.
 */
function startedArguments(args, options) {
  return options?.windowsVerbatimArguments ? args.map(readWindowsArgument) : args;
}

module.exports = { readWindowsArgument, readWindowsCommandLine, startedArguments };
