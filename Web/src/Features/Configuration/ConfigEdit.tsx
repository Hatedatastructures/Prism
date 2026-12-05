import { useMemo, useRef, useState } from 'react';
import type { ReactNode, RefObject } from 'react';
import { Textarea } from '@/Components/ui/textarea';

/** @brief 配置 JSON 顶层字段在编辑文本中的名称、行号和选区范围。 */
type OutlineField = Readonly<{ Name: string; Line: number; Start: number; End: number }>;

/** @brief 草稿、选区与输入由原生编辑框持有，行号和颜色随其滚动。 */
export function ConfigEdit(
    Input: Readonly<{
        EditorRef: RefObject<HTMLTextAreaElement | null>;
        Value: string;
        LineCount: number;
        ReadOnly: boolean;
        Invalid: boolean;
        OnChange: (Value: string) => void;
    }>,
): ReactNode {
    const LineNumbersRef = useRef<HTMLPreElement>(null);
    const SyntaxRef = useRef<HTMLPreElement>(null);
    const [Composing, SetComposing] = useState(false);
    const LineNumbers = useMemo(
        () => Array.from({ length: Input.LineCount }, (_, Index) => Index + 1).join('\n'),
        [Input.LineCount],
    );
    const { Syntax, Fields } = useMemo(
        () => HighlightJson(Input.Value.replace(/\r\n?/g, '\n'), !Input.Invalid),
        [Input.Value, Input.Invalid],
    );
    const FocusField = (Field: OutlineField): void => {
        const Editor = Input.EditorRef.current;
        if (!Editor) return;
        Editor.focus({ preventScroll: true });
        Editor.setSelectionRange(Field.Start, Field.End);
        const RowHeight = parseFloat(getComputedStyle(Editor).lineHeight);
        Editor.scrollTop = Math.max(0, Field.Line - 3) * RowHeight;
    };
    return (
        <div className="configuration-editor-layout">
            {Fields.length > 0 && (
                <nav className="configuration-outline" aria-label="配置字段目录">
                    <h3>字段目录</h3>
                    <ul aria-label="顶层字段">
                        {Fields.map(Field => (
                            <li key={Field.Start}>
                                <button type="button" onClick={() => FocusField(Field)}>
                                    <code>{Field.Name}</code><span>{Field.Line}</span>
                                </button>
                            </li>
                        ))}
                    </ul>
                </nav>
            )}
            <div className="configuration-code-editor">
                <div className="configuration-line-gutter" aria-hidden="true">
                    <pre ref={LineNumbersRef}>{LineNumbers}</pre>
                </div>
                <div className="configuration-code-field" data-composing={Composing}>
                    <div aria-hidden="true" className="configuration-code-syntax" translate="no">
                        <pre ref={SyntaxRef}>{Syntax}</pre>
                    </div>
                    <Textarea
                        ref={Input.EditorRef}
                        id="configuration-editor"
                        aria-label="配置 JSON"
                        className="configuration-code-input"
                        spellCheck={false}
                        autoCapitalize="off"
                        autoCorrect="off"
                        translate="no"
                        readOnly={Input.ReadOnly}
                        wrap="off"
                        aria-invalid={Input.Invalid ? true : undefined}
                        aria-describedby={Input.Invalid ? 'configuration-json-error' : undefined}
                        value={Input.Value}
                        onChange={Event => Input.OnChange(Event.target.value)}
                        onCompositionStart={() => SetComposing(true)}
                        onCompositionEnd={() => SetComposing(false)}
                        onScroll={Event => {
                            const { scrollTop, scrollLeft } = Event.currentTarget;
                            if (LineNumbersRef.current) LineNumbersRef.current.style.translate = `0 ${-scrollTop}px`;
                            if (SyntaxRef.current) SyntaxRef.current.style.translate = `${-scrollLeft}px ${-scrollTop}px`;
                        }}
                    />
                </div>
            </div>
        </div>
    );
}

function HighlightJson(Value: string, WithOutline: boolean): Readonly<{ Syntax: ReactNode; Fields: OutlineField[] }> {
    const Tokens = /"(?:[^"\\\r\n]|\\[^\r\n])*"(\s*:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:false|true|null)\b/g;
    const Parts: ReactNode[] = [];
    const Fields: OutlineField[] = [];
    let Offset = 0;
    let Depth = 0;
    let Line = 1;
    for (const Token of Value.matchAll(Tokens)) {
        const Start = Token.index;
        const End = Start + Token[0].length - (Token[1]?.length ?? 0);
        const Kind = Token[1] ? 'key' : Token[0].startsWith('"') ? 'string' : 'value';
        const Gap = Value.slice(Offset, Start);
        Parts.push(Gap);
        if (WithOutline) {
            // 字符串和值已被匹配，间隙中的容器符号才参与计算字段深度。
            for (const Char of Gap) {
                if (Char === '{' || Char === '[') Depth += 1;
                else if (Char === '}' || Char === ']') Depth -= 1;
                else if (Char === '\n') Line += 1;
            }
            if (Depth === 1 && Kind === 'key')
                Fields.push({ Name: JSON.parse(Value.slice(Start, End)) as string, Line, Start, End });
        }
        Parts.push(<span key={Start} data-json-token={Kind}>{Value.slice(Start, End)}</span>);
        Offset = End;
    }
    Parts.push(Value.slice(Offset));
    return { Syntax: Parts, Fields };
}
