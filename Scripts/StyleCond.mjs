// 分别验证预处理条件的两种语法树，避免将真实分支错误当成解析器限制。
export function HasSyntaxErrors(tree) {
  const pending = [tree.rootNode];
  while (pending.length) {
    const node = pending.pop();
    if (node.type === 'ERROR' || node.isMissing) return true;
    pending.push(...node.children);
  }
  return false;
}

export function ParseConditionalElse(parser, source) {
  const expression = /^(\s*#ifdef _WIN32[^\S\r\n]*\r?\n)((?:(?![ \t]*#)[^\r\n]*\r?\n)*?)([ \t]*else[ \t]*\r?\n)([ \t]*#endif[^\S\r\n]*(?:\r?\n|$))/gm;
  const matches = [...source.matchAll(expression)];
  if (!matches.length) return null;
  const blank = text => text.replace(/[^\r\n]/g, ' ');
  const rewrite = (windows) => {
    let text = source;
    for (const match of matches.toReversed()) {
      const replacement = blank(match[1]) + (windows ? match[2] + match[3] : blank(match[2] + match[3])) + blank(match[4]);
      text = text.slice(0, match.index) + replacement + text.slice(match.index + match[0].length);
    }
    return text;
  };
  const windowsTree = parser.parse(rewrite(true));
  const otherTree = parser.parse(rewrite(false));
  if (!windowsTree || !otherTree || HasSyntaxErrors(windowsTree) || HasSyntaxErrors(otherTree)) {
    windowsTree?.delete();
    otherTree?.delete();
    return null;
  }
  otherTree.delete();
  return { tree: windowsTree, recoveries: matches.map(match => ({
    start: source.slice(0, match.index).split('\n').length,
    end: source.slice(0, match.index + match[0].length).split('\n').length,
    type: 'ERROR', reason: 'conditional-else-parser-limit', signature: '#ifdef _WIN32 ... else #endif',
  })) };
}

