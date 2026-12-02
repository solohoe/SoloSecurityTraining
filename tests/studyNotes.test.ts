import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { emptyData } from '../src/core/model';
import { FLASH_NOTE_TAG, makeNote, makeStudyNote, noteTopic, notesFor, studyNotesFor, studyNoteTitle, studyNoteTopic, STUDY_NOTE_TAG } from '../src/core/studyNotes';
import { STUDY_ORDER } from '../src/core/study';
import { exportJson, parseBackup } from '../src/store/db';
import * as S from '../src/store/store';
import { deleteStudyNote, publishNote, publishStudyNote } from '../src/store/studyNotes';

describe('Study Guide notes', () => {
  it('builds tagged notes and filters them per certification, newest first', () => {
    const a = makeStudyNote('NETP', '', 'Port 22 = SSH', '1.4 Ports and protocols', 10);
    const b = makeStudyNote('NETP', 'VLANs', 'Trunks carry many VLANs', undefined, 20);
    const c = makeStudyNote('SECP', 'CIA', 'Confidentiality, integrity, availability', undefined, 30);
    const other = { ...makeStudyNote('NETP', 'x', 'y', undefined, 40), tags: ['personal'] };
    expect(a.title).toBe('Study notes');
    expect(a.tags).toEqual([STUDY_NOTE_TAG, 'NETP', '1.4 Ports and protocols']);
    expect(studyNotesFor([a, b, c, other], 'NETP').map((n) => n.body)).toEqual(['Trunks carry many VLANs', 'Port 22 = SSH']);
    expect(studyNoteTopic(a, 'NETP')).toBe('1.4 Ports and protocols');
    expect(studyNoteTopic(b, 'NETP')).toBeUndefined();
    expect(studyNoteTitle('Network+', '2.1 Routing', Date.UTC(2026, 10, 30))).toMatch(/^Network\+ · 2\.1 Routing · /);
  });

  it('publishes, edits, deletes, and keeps notes in backups', async () => {
    await S.init();
    S.update(() => emptyData());
    expect(() => publishStudyNote('NETP', 't', '   ', undefined)).toThrow();
    const n = publishStudyNote('NETP', 'Subnetting', '/26 = 64 addresses', '1.7 IPv4 addressing', undefined, 100);
    expect(S.getData().notes).toHaveLength(1);
    const e = publishStudyNote('NETP', '', '/26 = 64 addresses, 62 usable', undefined, n.id, 200);
    expect(e.id).toBe(n.id);
    expect(e.title).toBe('Subnetting');
    expect(e.createdAt).toBe(100);
    expect(e.updatedAt).toBe(200);
    expect(studyNoteTopic(e, 'NETP')).toBe('1.7 IPv4 addressing');
    expect(S.getData().notes).toHaveLength(1);
    expect(parseBackup(exportJson(S.getData())).notes).toEqual(S.getData().notes);
    deleteStudyNote(n.id);
    expect(S.getData().notes).toEqual([]);
  });

  it('keeps flashcard notes separate from Study Guide notes, with or without a certification', async () => {
    const f1 = makeNote(FLASH_NOTE_TAG, 'NETP', '', 'PoE+ is 30 W', 'Layer 1', 10);
    const f2 = makeNote(FLASH_NOTE_TAG, undefined, 'Mixed deck', 'Port 3389 = RDP', undefined, 20);
    const s1 = makeStudyNote('NETP', 'Lesson', 'OSI layers', '1.1 OSI', 30);
    expect(f1.title).toBe('Flashcard notes');
    expect(f1.tags).toEqual([FLASH_NOTE_TAG, 'NETP', 'Layer 1']);
    expect(f2.tags).toEqual([FLASH_NOTE_TAG]);
    expect(notesFor([f1, f2, s1], FLASH_NOTE_TAG).map((n) => n.id)).toEqual([f2.id, f1.id]);
    expect(notesFor([f1, f2, s1], FLASH_NOTE_TAG, 'NETP').map((n) => n.id)).toEqual([f1.id]);
    expect(studyNotesFor([f1, f2, s1], 'NETP').map((n) => n.id)).toEqual([s1.id]);
    expect(noteTopic(f1, FLASH_NOTE_TAG, STUDY_ORDER)).toBe('Layer 1');
    expect(noteTopic(f2, FLASH_NOTE_TAG, STUDY_ORDER)).toBeUndefined();
    await S.init();
    S.update(() => emptyData());
    const saved = publishNote(FLASH_NOTE_TAG, 'SECP', '', 'CIA = confidentiality, integrity, availability', 'CIA', undefined, 5);
    expect(S.getData().notes).toEqual([saved]);
    expect(notesFor(S.getData().notes, STUDY_NOTE_TAG)).toEqual([]);
  });
});
