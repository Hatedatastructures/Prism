import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, posix, relative, sep } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseSync, Visitor } from 'vite';

test('所有字面量 @/ 导入在区分大小写的源码树中可解析', T => {
    const Root = fileURLToPath(new URL('../src/', import.meta.url));
    const Files = new Set(readdirSync(Root, { recursive: true, withFileTypes: true })
        .filter(Entry => Entry.isFile())
        .map(Entry => relative(Root, join(Entry.parentPath, Entry.name)).split(sep).join('/')));
    const Extensions = ['', '.mjs', '.js', '.mts', '.ts', '.jsx', '.tsx', '.json'];
    const Missing: string[] = [];
    let Checked = 0;
    for (const File of Files) {
        if (!/\.[cm]?[jt]sx?$/.test(File)) continue;
        const Parsed = parseSync(File, readFileSync(join(Root, File), 'utf8'));
        assert.equal(Parsed.errors.length, 0, `无法解析 ${File}`);
        function Check(Specifier: unknown) {
            if (typeof Specifier !== 'string' || !Specifier.startsWith('@/')) return;
            ++Checked;
            const Target = posix.normalize(Specifier.slice(2).replace(/[?#].*$/, ''));
            if (![Target, posix.join(Target, 'index')].some(Base => Extensions.some(Ext => Files.has(Base + Ext))))
                Missing.push(`${File} -> ${Specifier}`);
        }
        new Visitor({
            ImportDeclaration: Node => Check(Node.source.value),
            ExportAllDeclaration: Node => Check(Node.source.value),
            ExportNamedDeclaration: Node => Check(Node.source?.value),
            ImportExpression: Node => { if (Node.source.type === 'Literal') Check(Node.source.value); },
        }).visit(Parsed.program);
    }
    T.diagnostic(`alias imports checked=${Checked} unresolved=${Missing.length}`);
    assert.ok(Checked > 0, '源码树中应有实际别名引用');
    assert.deepEqual(Missing.sort(), []);
});
