// Flashcard quiz (0.29.0): type the answer to the front of a card, check it, then decide whether you got it.
import { useEffect, useRef, useState } from 'react';
import type { FlashCard } from '../../core/model';
import { checkAnswer, type AnswerCheck } from '../../core/flashQuiz';

const VERDICT_TEXT: Record<AnswerCheck['verdict'], string> = {
  correct: 'Looks correct',
  close: 'Partly there – compare with the answer',
  incorrect: 'Not quite – compare with the answer',
};

export function FlashQuiz({ card, box, onGrade, onSkip, autoFocus }: {
  card: FlashCard; box: number; onGrade: (ok: boolean) => void; onSkip?: () => void; autoFocus: boolean;
}) {
  const [typed, setTyped] = useState('');
  const [result, setResult] = useState<AnswerCheck | null>(null);
  const [score, setScore] = useState({ right: 0, total: 0 });
  const input = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    setTyped('');
    setResult(null);
    if (autoFocus) input.current?.focus();
  }, [card.id]);

  const check = () => {
    if (!typed.trim() || result) return;
    setResult(checkAnswer(typed, card.back));
  };
  const grade = (ok: boolean) => {
    setScore((s) => ({ right: s.right + (ok ? 1 : 0), total: s.total + 1 }));
    onGrade(ok);
  };

  return (
    <div className="card col flash-quiz" style={{ gap: 10 }} data-tutor-unanswered={result ? undefined : 'true'}>
      <div className="row tiny muted"><span className="grow">{card.topic}{card.custom ? ' · custom' : ''}</span><span>box {box}</span>
        {score.total > 0 && <span>· this session {score.right}/{score.total}</span>}</div>
      <div className="flash-quiz-front">{card.front}</div>
      <label className="small" htmlFor="flash-quiz-answer">Your answer</label>
      <textarea id="flash-quiz-answer" ref={input} rows={2} value={typed} disabled={!!result}
        placeholder="Type the answer, then press Check (Enter)"
        onChange={(e) => setTyped(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); check(); } }} />
      {!result ? (
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <button className="btn primary" disabled={!typed.trim()} onClick={check}>Check</button>
          <button className="btn" onClick={() => setResult(checkAnswer('', card.back))}>I don’t know – show answer</button>
          {onSkip && <button className="btn ghost" onClick={onSkip}>Skip →</button>}
        </div>
      ) : (
        <div className="col" style={{ gap: 8 }} aria-live="polite">
          <div className={`flash-quiz-verdict v-${result.verdict}`}>
            <b>{typed.trim() ? VERDICT_TEXT[result.verdict] : 'Here is the answer'}</b>
            {typed.trim() && result.missingNumbers.length > 0 && <span className="small"> · check the number{result.missingNumbers.length > 1 ? 's' : ''}: {result.missingNumbers.join(', ')}</span>}
          </div>
          <div className="flash-quiz-answer"><span className="flash-panel-label">Answer</span><div>{card.back}</div></div>
          <div className="tiny muted">The check compares key words and numbers, so a correct answer in different words can show as partly there. You decide:</div>
          <div className="row" style={{ gap: 8 }}>
            <button className={`btn ${result.verdict === 'correct' ? 'primary' : ''}`} onClick={() => grade(true)}>I got it</button>
            <button className="btn danger" onClick={() => grade(false)}>I missed it</button>
          </div>
        </div>
      )}
    </div>
  );
}
