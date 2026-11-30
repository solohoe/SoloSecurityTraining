import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { emptyData } from '../src/core/model';
import { makeStudyNote, studyNotesFor, studyNoteTitle, studyNoteTopic, STUDY_NOTE_TAG } from '../src/core/studyNotes';
import { exportJson, parseBackup } from '../src/store/db';
import * as S from '../src/store/store';
import { deleteStudyNote, publishStudyNote } from '../src/store/studyNotes';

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
});
