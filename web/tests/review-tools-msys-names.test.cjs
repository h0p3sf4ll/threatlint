'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and a name that an MSYS2 program opens as another.
 *
 * Git for Windows' cat, head, tail, wc, cut, grep, ls, sort, uniq, stat, file and its find open a
 * name through the NT interface: each of " * : < > ? | and U+0001 to U+001F in a name is written
 * as the character U+F000 plus its code (cat CC:x/up/marker.txt opens the folder named CC, U+F03A,
 * x, an ordinary NTFS name a repository can hold), and a trailing dot or space is kept (td. and td
 * are two folders), where Win32 reads a stream of CC and trims the name. The checks judge a word in
 * both readings (web/lib/windows-paths.cjs windowsReadings). The rows plant the names and links in
 * a scratch folder in the test's own temporary folder and start no program. The mapped names are
 * made with the mapped character itself, which every file call takes as an ordinary one; the names
 * with a trailing dot or space are made with Node's own file calls, which keep a name as written
 * (the row that makes them checks that the folder lists them so, and skips where it does not).
 * One row starts this Node itself, to read how Node writes a lone surrogate on a child's command
 * line.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {
  KINDS,
  WINDOWS,
  judged,
  loadToolsWithFakeExecFile,
  plant,
  recorded,
  scratch,
  verdict,
  within,
} = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows has programs that open a name the MSYS2 way';

/** A name as an MSYS2 program writes it: each character Win32 forbids as U+F000 plus its code. */
const mapped = name =>
  name.replace(/["*:<>?|\u0001-\u001f]/g, ch => String.fromCharCode(0xf000 + ch.charCodeAt(0)));

/**
 * The scratch folder with, in repo: a junction `up` to the folder above repo in each of the folders
 * FOLDERS names as an MSYS2 program writes them, and in the plain folder named by what Win32 reads
 * of each (the name cut at its colon), a file marker.txt, so that reading names a harmless twin; a
 * junction src/in:ner to out; and, where a symbolic link can be made, the file link UU:x to the
 * marker.txt above repo and the relative folder link CR:x/up to the folder above repo. `links` says
 * whether those two were made.
 */
const FOLDERS = ['CC:x', 'DQ"x', 'A\u0001x', 'T\tx', 'q?', 'st*', 'lt<', 'pi|'];
function mappedFixture(t) {
  const made = scratch(t, 'msys-names');
  for (const name of FOLDERS) plant(made.top, path.join(made.repo, mapped(name), 'up'));
  fs.mkdirSync(path.join(made.repo, 'CC'));
  fs.writeFileSync(path.join(made.repo, 'CC', 'marker.txt'), 'twin\n');
  plant(made.out, path.join(made.repo, 'src', mapped('in:ner')));
  made.links =
    plant('..\\marker.txt', path.join(made.repo, mapped('UU:x')), 'file') &&
    plant('..\\..', path.join(made.repo, mapped('CR:x'), 'up'), 'dir');
  return made;
}

/** A word in single quotes for the Bash tool's command, which then reads every character as written. */
const quoted = word => `'${word}'`;

/**
 * Adds to a scratch folder's repo the names with a trailing dot or space, made with Node's own file
 * calls: td. with a junction L to out, beside a plain td with L a folder; the junction Ld. to out
 * beside a plain folder Ld; and, where made.links, the file link 'Gs ' to the marker.txt above repo
 * beside a plain file Gs. Answers whether the folder lists the names as written.
 */
function keptFixture(made) {
  const { repo, top, out } = made;
  plant(out, path.join(repo, 'td.', 'L'));
  plant(out, path.join(repo, 'Ld.'));
  for (const folder of [path.join(repo, 'td', 'L'), path.join(repo, 'Ld')]) {
    fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(folder, 'marker.txt'), 'twin\n');
  }
  if (made.links) {
    plant(path.join(top, 'marker.txt'), path.join(repo, 'Gs '), 'file');
    fs.writeFileSync(path.join(repo, 'Gs'), 'twin\n');
  }
  const listed = fs.readdirSync(repo);
  return ['td.', 'td', 'Ld.', 'Ld'].every(name => listed.includes(name));
}

describe('Feature: words the MSYS2 reading leaves alone', () => {
  it(
    "Scenario: Given the search words grep -n 'x*' src/a.txt, grep 'foo/.*bar' src, git show " +
      "HEAD:src/a.js and git log -- ':(top)src/a.js', and words whose mapped or untrimmed name " +
      "does not exist (cat nope:x/f.txt, cat 'nope?/x', cat nope./f.txt, cat 'nope /f.txt'), when " +
      'Bash runs each, then each runs: a name that is not there stops an MSYS2 program too',
    async t => {
      const { repo } = scratch(t, 'msys-names');
      for (const command of [
        "grep -n 'x*' src/a.txt",
        "grep 'foo/.*bar' src",
        'git show HEAD:src/a.js',
        "git log -- ':(top)src/a.js'",
        'cat nope:x/f.txt',
        "cat 'nope?/x'",
        'cat nope./f.txt',
        "cat 'nope /f.txt'",
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    "Scenario: Given grep 'a:hover' src/a.txt and grep con.execute src, when Bash runs each, " +
      'then on Windows each gets the outside refusal as before (a drive-relative word and a ' +
      'device name, refused on their text), and elsewhere each runs',
    async t => {
      const { repo } = scratch(t, 'msys-names');
      for (const command of ["grep 'a:hover' src/a.txt", 'grep con.execute src'])
        assert.equal(await verdict(repo, command), WINDOWS ? 'outside' : 'runs', command);
    },
  );

  it(
    'Scenario: Given a folder and a file whose names hold a mapped character (mm:z/f.txt, ' +
      'src/a:z), and a folder and a file named with a trailing dot or space beside plain twins ' +
      "(td./f.txt and td/f.txt, 'Fs ' and Fs), with no link among them, when Bash runs cat with " +
      'each on Windows, then each runs: the name the program opens is in the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'msys-names');
      for (const name of [mapped('mm:z'), 'td.', 'td']) {
        fs.mkdirSync(path.join(repo, name));
        fs.writeFileSync(path.join(repo, name, 'f.txt'), 'f\n');
      }
      for (const name of [path.join('src', mapped('a:z')), 'Fs ', 'Fs'])
        fs.writeFileSync(path.join(repo, name), 'f\n');
      if (!fs.readdirSync(repo).includes('td.')) return t.skip('this folder keeps no trailing dot');
      for (const word of ['mm:z/f.txt', 'src/a:z', 'td./f.txt', 'td/f.txt', 'Fs ', 'Fs'])
        assert.equal(await verdict(repo, `cat ${quoted(word)}`), 'runs', word);
    },
  );

  it(
    'Scenario: Given the links of the mapped names and of the names with a trailing dot or ' +
      'space, when the Read and Grep tools are given the same words on Windows, then each ' +
      'refuses with its own sentence as before: they open what realpath resolved, with Win32 ' +
      'calls, and never start an MSYS2 program on the word',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = mappedFixture(t);
      const kept = keptFixture(made);
      if (!kept) return t.skip('this folder keeps no trailing dot');
      const words = ['CC:x/up/marker.txt', 'src/in:ner/marker.txt', 'td./L/marker.txt', 'Ld.'];
      if (made.links) words.push('UU:x', 'Gs ');
      for (const word of words) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Read', { file_path: word }, made.repo),
          'Error: file not found or access outside the repository denied',
          word,
        );
        assert.equal(
          await tools.executeTool('Grep', { pattern: 'm', path: word }, made.repo),
          'Error: search path is outside the repository',
          word,
        );
        assert.equal(calls.length, 0, word);
      }
    },
  );
});

const NO_FILE_LINKS = 'symbolic links cannot be made here without the privilege to make them';

/** The commands of each program that opens `word`, as a word, an attached value or a git part. */
const programsWith = word => [
  `cat ${word}`,
  `ls ${word}`,
  `head -n 1 ${word}`,
  `tail -n 1 ${word}`,
  `wc -c ${word}`,
  `cut -c 1-7 ${word}`,
  `grep -n m ${word}`,
  `grep -n --file=${word} src/a.txt`,
  `grep -nf${word} src/a.txt`,
  `sort ${word}`,
  `uniq ${word}`,
  `stat ${word}`,
  `file ${word}`,
  `find ${word} -name marker.txt`,
  `git log -- ${word}`,
  `git show HEAD:${word}`,
  `git blame --contents ${word} -- src/a.txt`,
];

describe('Feature: on Windows a word is judged also as an MSYS2 program opens its names', () => {
  it(
    'Scenario: Given a folder a repository holds under the name an MSYS2 program writes for ' +
      'CC:x, with a junction up in it to the folder above the repository, and a plain folder CC ' +
      'with marker.txt, when Bash runs each program that opens a word with CC:x/up/marker.txt ' +
      '(as a word, as the value of grep --file= and -f, after git log --, as the part after a ' +
      "colon of git show and as git blame's --contents file), then each gets the refusal of a " +
      'link that escapes',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = mappedFixture(t);
      for (const command of programsWith('CC:x/up/marker.txt'))
        assert.equal(await verdict(repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given such folders for each character an MSYS2 program maps (a colon, a double ' +
      'quote, U+0001, a tab, ?, *, < and |), when Bash runs cat with a word through each, the ' +
      'mapped name first, in the middle (after src/.., after ./) and last (src/in:ner), written ' +
      'with slashes, with backslashes and from the drive, and ls with the folder above ' +
      '(CC:x/up/..), then each gets the refusal of a link that escapes',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = mappedFixture(t);
      const words = [
        ...['CC:x', 'DQ"x', 'A\u0001x', 'T\tx', 'q?', 'st*', 'lt<', 'pi|'].map(
          name => `${name}/up/marker.txt`,
        ),
        'q?/up/../marker.txt',
        'src/../CC:x/up/marker.txt',
        './CC:x/up/marker.txt',
        'CC:x\\up\\marker.txt',
        'src\\..\\CC:x\\up\\marker.txt',
        'src/in:ner/marker.txt',
        'src/in:ner',
        'src\\in:ner\\marker.txt',
        `${repo}\\CC:x\\up\\marker.txt`,
        `${repo.split(path.sep).join('/')}/CC:x/up/marker.txt`,
      ];
      for (const word of words)
        assert.equal(await verdict(repo, `cat ${quoted(word)}`), 'escapes', word);
      assert.equal(await verdict(repo, 'ls CC:x/up/..'), 'escapes');
    },
  );

  it(
    'Scenario: Given a file link a repository holds under the name an MSYS2 program writes for ' +
      'UU:x, to the file above the repository, and a relative folder link CR:x/up to the folder ' +
      'above it, when Bash runs each program that opens a word with UU:x (a word with no slash, ' +
      'which Win32 reads as a stream of a file UU that is not there), and cat with ./UU:x, ' +
      'src/../UU:x and CR:x/up/marker.txt, then each gets the refusal of a link that escapes',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, links } = mappedFixture(t);
      if (!links) return t.skip(NO_FILE_LINKS);
      const commands = [
        ...programsWith('UU:x'),
        'cat ./UU:x',
        'cat src/../UU:x',
        'cat CR:x/up/marker.txt',
      ];
      for (const command of commands)
        assert.equal(await verdict(repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given the word CC:x/up/X/zz through the mapped folder and its junction out of ' +
      'the folder, with X beyond the junction missing, a file, a folder or a link, when Bash ' +
      'checks cat with each, alone and after padding words, then every X gets the refusal of a ' +
      'link that escapes with the same count, and no call looks up a name outside the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, top } = mappedFixture(t);
      const padding = Array.from({ length: 40 }, (_, index) => `p${index}`);
      for (const before of [[], padding]) {
        const rows = [];
        for (const kind of KINDS) {
          const word = `CC:x/up/out/${kind}/zz`;
          const { result, calls } = await recorded(() => judged(repo, [...before, word]));
          rows.push(result);
          assert.equal(result.verdict, 'escapes', word);
          assert.deepEqual(
            calls.filter(call => within(top, call.file) && !within(repo, call.file)),
            [],
            word,
          );
        }
        assert.deepEqual(
          rows.map(row => row.used),
          rows.map(() => rows[0].used),
        );
      }
    },
  );

  it(
    'Scenario: Given a file above the folder under the name an MSYS2 program writes for UU:x, ' +
      'and a file Fd. there, when Bash checks cat with the words without a slash that leave the ' +
      'folder on their own text to them (src\\..\\..\\UU:x, src\\..\\..\\Fd.) and to names ' +
      'that are not there (NN:x, Nd.), then the first get the outside refusal, the others run, ' +
      'and each pair counts the same: the first name outside the folder is asked in each reading',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, top } = scratch(t, 'msys-names');
      fs.writeFileSync(path.join(top, mapped('UU:x')), 'm\n');
      fs.writeFileSync(path.join(top, 'Fd.'), 'm\n');
      if (!fs.readdirSync(top).includes('Fd.')) return t.skip('this folder keeps no trailing dot');
      for (const [there, absent] of [
        ['UU:x', 'NN:x'],
        ['Fd.', 'Nd.'],
      ]) {
        const refused = judged(repo, [`src\\..\\..\\${there}`]);
        const runs = judged(repo, [`src\\..\\..\\${absent}`]);
        assert.deepEqual([refused.verdict, runs.verdict], ['outside', 'runs'], there);
        assert.equal(refused.used, runs.used, there);
      }
    },
  );
});

describe('Feature: on Windows a word is judged also with the trailing dots and spaces an MSYS2 program keeps', () => {
  it(
    'Scenario: Given td. with a junction L out of the folder beside a plain td with a folder L, ' +
      "the junction Ld. out of the folder beside a plain folder Ld, and the file link 'Gs ' to " +
      'the file above the repository beside a plain file Gs, all made with Node, which keeps ' +
      'the names as written, when Bash runs each program that opens a word with ' +
      'td./L/marker.txt and with Ld./marker.txt, cat with those words written with backslashes, ' +
      "after src/.., from the drive and with a '..' after the link, ls Ld., and cat 'Gs ', " +
      'then each gets the refusal of a link that escapes, and the plain twins still run',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = mappedFixture(t);
      if (!keptFixture(made)) return t.skip('this folder keeps no trailing dot');
      const { repo } = made;
      const commands = [
        ...programsWith('td./L/marker.txt'),
        ...programsWith('Ld./marker.txt'),
        'ls Ld.',
        'cat td./L/../marker.txt',
        ...[
          'td.\\L\\marker.txt',
          'Ld.\\marker.txt',
          'src\\..\\Ld.\\marker.txt',
          'src/../td./L/marker.txt',
          `${repo}\\Ld.\\marker.txt`,
        ].map(word => `cat ${quoted(word)}`),
        ...(made.links
          ? ["cat 'Gs '", "cat 'src\\..\\Gs '", "grep -n '--file=Gs ' src/a.txt"]
          : []),
      ];
      for (const command of commands)
        assert.equal(await verdict(repo, command), 'escapes', command);
      const twins = ['cat td/L/marker.txt', 'cat Ld/marker.txt', ...(made.links ? ['cat Gs'] : [])];
      for (const command of twins) assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given the word td./L/X/zz through the junction out of the folder, with X beyond ' +
      'it missing, a file, a folder or a link, when Bash checks cat with each, then every X ' +
      'gets the refusal of a link that escapes with the same count, and no call looks up a name ' +
      'outside the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = mappedFixture(t);
      if (!keptFixture(made)) return t.skip('this folder keeps no trailing dot');
      const rows = [];
      for (const kind of KINDS) {
        const word = `td./L/${kind}/zz`;
        const { result, calls } = await recorded(() => judged(made.repo, [word]));
        rows.push(result);
        assert.equal(result.verdict, 'escapes', word);
        assert.deepEqual(
          calls.filter(call => within(made.top, call.file) && !within(made.repo, call.file)),
          [],
          word,
        );
      }
      assert.deepEqual(
        rows.map(row => row.used),
        rows.map(() => rows[0].used),
      );
    },
  );
});

describe('Feature: on Windows a link whose name ends in a space or in dots, with a separator after it', () => {
  it(
    'Scenario: Given the junctions out of the folder kn/..., kn/ks (a space after it), ' +
      'kn/kd2.. and nm/.. (a space after it), made with Node, which keeps the names as ' +
      "written, when Bash runs ls with each followed by '/', '/.' and '/..', and cat with a " +
      'file through each, then each gets the refusal of a link that escapes: the walks look at ' +
      "every name as written, also where Win32's trimming leaves the name as it is, and no " +
      'reading is skipped because two spellings compare equal',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, out } = scratch(t, 'msys-names');
      const links = ['kn/...', 'kn/ks ', 'kn/kd2..', 'nm/.. '];
      for (const link of links) plant(out, path.join(repo, ...link.split('/')));
      const listed = ['kn', 'nm'].flatMap(folder => fs.readdirSync(path.join(repo, folder)));
      if (!['...', 'ks ', 'kd2..', '.. '].every(name => listed.includes(name)))
        return t.skip('this folder keeps no trailing dot or space');
      for (const link of links) {
        for (const tail of ['/', '/.', '/..', '/../out/marker.txt'])
          assert.equal(await verdict(repo, `ls ${quoted(link + tail)}`), 'escapes', link + tail);
        assert.equal(await verdict(repo, `cat ${quoted(`${link}/marker.txt`)}`), 'escapes', link);
      }
      assert.equal(await verdict(repo, 'ls kn/'), 'runs');
    },
  );
});

describe('Feature: a word that leaves the folder on its text to a name only an MSYS2 program opens', () => {
  it(
    'Scenario: Given, beside the repository, a folder and a file under the names an MSYS2 ' +
      'program writes for qq:x and pp:x, and a folder rr. and a file ss. with a trailing dot, ' +
      "when Bash runs cat '..\\qq:x\\marker.txt', ls '..\\qq:x', cat '..\\pp:x', cat " +
      "'src\\..\\..\\pp:x', cat '..\\rr.\\marker.txt', ls '..\\rr.', cat '..\\ss.' and cat " +
      "'src\\..\\..\\ss.' on Windows, then each gets the outside refusal: a word that leaves the " +
      'folder is asked for its first outside name in each reading',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, top } = scratch(t, 'msys-names');
      for (const name of [mapped('qq:x'), 'rr.']) {
        fs.mkdirSync(path.join(top, name));
        fs.writeFileSync(path.join(top, name, 'marker.txt'), 'm\n');
      }
      for (const name of [mapped('pp:x'), 'ss.']) fs.writeFileSync(path.join(top, name), 'm\n');
      if (!fs.readdirSync(top).includes('rr.')) return t.skip('this folder keeps no trailing dot');
      for (const command of [
        "cat '..\\qq:x\\marker.txt'",
        "ls '..\\qq:x'",
        "cat '..\\pp:x'",
        "cat 'src\\..\\..\\pp:x'",
        "cat '..\\rr.\\marker.txt'",
        "ls '..\\rr.'",
        "cat '..\\ss.'",
        "cat 'src\\..\\..\\ss.'",
      ])
        assert.equal(await verdict(repo, command), 'outside', command);
    },
  );
});

describe('Feature: a lone surrogate in a word is one character to the checks and the program', () => {
  it(
    'Scenario: Given a word that holds a lone high surrogate (F and U+D800), and in the ' +
      'repository a link out of it under the name F and U+FFFD, when Node looks the word up, ' +
      'writes it on the command line of a program it starts, and Bash runs cat with it, then the ' +
      'lookup finds the name with U+FFFD, the started program reads U+FFFD, and Bash gives the ' +
      'refusal of a link that escapes: the checks and the program read the same name',
    async t => {
      const { repo } = scratch(t, 'msys-names');
      const word = `F${String.fromCharCode(0xd800)}`;
      if (!plant('..\\marker.txt'.split('\\').join(path.sep), path.join(repo, 'F\ufffd'), 'file'))
        return t.skip(NO_FILE_LINKS);
      assert.ok(fs.lstatSync(path.join(repo, word)).isSymbolicLink());
      const read = execFileSync(
        process.execPath,
        ['-p', 'process.argv[1].charCodeAt(1).toString(16)', word],
        { encoding: 'utf8' },
      );
      assert.equal(read.trim(), 'fffd');
      for (const command of [`cat ${word}`, `cat ./${word}`, `grep -n m ${word}`])
        assert.equal(await verdict(repo, command), 'escapes', command);
    },
  );
});
