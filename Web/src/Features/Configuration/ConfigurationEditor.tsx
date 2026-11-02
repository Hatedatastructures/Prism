import { useMemo, useRef } from 'react';
import type { ReactNode } from 'react';
import { Textarea } from '@/Components/ui/textarea';

/** @brief 行号只跟随原生编辑框滚动；草稿、选区与输入仍由同一个 textarea 持有。 */
export function ConfigurationEditor(Input: Readonly<{
    Value: string; ReadOnly: boolean; Invalid: boolean; OnChange: (Value: string) => void;
}>): ReactNode {
    const Gutter = useRef<HTMLDivElement>(null);
    const LineCount = Input.Value.split(/\r\n|\r|\n/).length;
    const LineNumbers = useMemo(() => Array.from({ length: LineCount }, (_, Index) => Index + 1).join('\n'), [LineCount]);
    return <div className="configuration-code-editor">
        <div className="configuration-line-gutter" ref={Gutter} aria-hidden="true"><pre>{LineNumbers}</pre></div>
        <Textarea id="configuration-editor" aria-label="配置 JSON" className="configuration-code-input"
            spellCheck={false} readOnly={Input.ReadOnly} wrap="off" aria-invalid={Input.Invalid ? true : undefined}
            aria-describedby={Input.Invalid ? 'configuration-json-error' : undefined} value={Input.Value}
            onChange={Event => Input.OnChange(Event.target.value)}
            onScroll={Event => { if (Gutter.current) Gutter.current.scrollTop = Event.currentTarget.scrollTop; }} />
    </div>;
}
