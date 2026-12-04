// A box beside a flashcard where the learner writes the answer in their own words (0.30.0).
// Saved per card (with backups and sync) shortly after typing stops and when the box loses focus.
import { useEffect, useRef, useState } from 'react';
import { setCardNote } from '../../store/cardNotes';

export function CardNote({ cardId, saved, label = 'Your answer', compact }: { cardId: string; saved: string; label?: string; compact?: boolean }) {
  const [text, setText] = useState(saved);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const dirty = useRef(false);

  // Follow changes made elsewhere (another device, or the card changing) unless the learner is mid-edit.
  useEffect(() => {
    if (!dirty.current) setText(saved);
  }, [saved, cardId]);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  const flush = (value: string) => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    dirty.current = false;
    if (value !== saved) setCardNote(cardId, value);
  };
  const change = (value: string) => {
    setText(value);
    dirty.current = true;
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => flush(value), 600);
  };

  const id = `card-note-${cardId}`;
  return (
    <div className={`flash-note-panel${compact ? ' compact' : ''}`}>
      <div className="row flash-note-head">
        <label className="flash-panel-label grow" htmlFor={id}>{label}</label>
        {text && <button type="button" className="btn sm ghost flash-note-erase" aria-label={`Erase your answer`} onClick={() => { setText(''); flush(''); }}>Erase</button>}
      </div>
      <textarea id={id} rows={compact ? 2 : 3} value={text} placeholder="Write it here in your own words…"
        onChange={(e) => change(e.target.value)} onBlur={(e) => flush(e.target.value)} />
    </div>
  );
}
