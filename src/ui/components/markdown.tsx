// Small, safe Markdown-lite renderer (React text nodes only): headings, code fences, inline code, bold, bullets,
// and links to lab IDs.
import { labById } from '../../labs';

export function renderMd(md: string) {
  // deliberately small renderer: headings, code fences, inline code, bullets, links to labs
  const out: JSX.Element[] = [];
  const blocks = md.split(/```/);
  blocks.forEach((b, i) => {
    if (i % 2 === 1) out.push(<pre key={i} className="cmd" style={{ display: 'block', whiteSpace: 'pre-wrap' }}>{b.replace(/^\w*\n/, '')}</pre>);
    else
      b.split('\n').forEach((line, j) => {
        const k = `${i}-${j}`;
        const inline = (s: string) => s.split(/(`[^`]+`|\*\*[^*]+\*\*|\b[A-Z]{3}-\d{3}\b)/).map((p, x) => (p.startsWith('`') ? <code key={x}>{p.slice(1, -1)}</code> : /^\*\*[^*]+\*\*$/.test(p) ? <b key={x}>{p.slice(2, -2)}</b> : /^[A-Z]{3}-\d{3}$/.test(p) && labById(p) ? <a key={x} href={`#lab-${p}`}>{p}</a> : p));
        if (/^### /.test(line)) out.push(<h3 key={k}>{inline(line.slice(4))}</h3>);
        else if (/^## /.test(line)) out.push(<h2 key={k}>{inline(line.slice(3))}</h2>);
        else if (/^# /.test(line)) out.push(<h1 key={k}>{inline(line.slice(2))}</h1>);
        else if (/^[-*] /.test(line)) out.push(<div key={k} style={{ paddingLeft: 12 }}>• {inline(line.slice(2))}</div>);
        else out.push(<div key={k} style={{ minHeight: '1em' }}>{inline(line)}</div>);
      });
  });
  return out;
}
