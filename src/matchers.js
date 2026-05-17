export function globToRegExp(glob) {
  let source = '^';
  let index = 0;

  while (index < glob.length) {
    const char = glob[index];
    const next = glob[index + 1];

    if (char === '*') {
      if (next === '*') {
        const after = glob[index + 2];
        if (after === '/') {
          source += '(?:.*\\/)?';
          index += 3;
        } else {
          source += '.*';
          index += 2;
        }
      } else {
        source += '[^/]*';
        index += 1;
      }
      continue;
    }

    if (char === '?') {
      source += '[^/]';
    } else {
      source += escapeRegExp(char);
    }
    index += 1;
  }

  source += '$';
  return new RegExp(source);
}

export function matchesGlob(path, glob) {
  return globToRegExp(glob).test(path);
}

export function matchesAny(path, globs = []) {
  return globs.some((glob) => matchesGlob(path, glob));
}

function escapeRegExp(char) {
  return '\\^$.*+?()[]{}|'.includes(char) ? `\\${char}` : char;
}
