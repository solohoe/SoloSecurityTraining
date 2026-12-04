import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { emptyData } from '../src/core/model';
import { exportJson, parseBackup } from '../src/store/db';
import * as S from '../src/store/store';
import { eraseCardNotes, setCardNote } from '../src/store/cardNotes';

describe('flashcard answer boxes', () => {
  it('saves per card, removes empty boxes, and survives backups (old backups load empty)', async () => {
    await S.init();
    S.update(() => emptyData());
    setCardNote('b1', 'TCP 22');
    setCardNote('b2', 'TCP 23');
    setCardNote('b2', '   ');
    expect(S.getData().cardNotes).toEqual({ b1: 'TCP 22' });
    expect(parseBackup(exportJson(S.getData())).cardNotes).toEqual({ b1: 'TCP 22' });
    const old = JSON.parse(exportJson(S.getData()));
    delete old.data.cardNotes;
    expect(parseBackup(JSON.stringify(old)).cardNotes).toEqual({});
    old.data.cardNotes = { b1: 5 };
    expect(() => parseBackup(JSON.stringify(old))).toThrow(/flashcard notes/);
  });

  it('erases only the given cards', async () => {
    await S.init();
    S.update(() => emptyData());
    setCardNote('b1', 'one');
    setCardNote('b2', 'two');
    setCardNote('b3', 'three');
    expect(eraseCardNotes(['b1', 'b3', 'b9'])).toBe(2);
    expect(S.getData().cardNotes).toEqual({ b2: 'two' });
    expect(eraseCardNotes([])).toBe(0);
  });
});
