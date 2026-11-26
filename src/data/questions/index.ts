import { parseQuestions, type Question } from '../../core/quiz';
import { NETP_Q } from './netp';
import { SECP_Q } from './secp';
import { CYSA_Q } from './cysa';
import { GICSP_Q } from './gicsp';
import { GRID_Q } from './grid';

export const BANK: Question[] = parseQuestions([NETP_Q, SECP_Q, CYSA_Q, GICSP_Q, GRID_Q].join('\n\n'));
export const QUESTION_BY_ID: Record<string, Question> = Object.fromEntries(BANK.map((q) => [q.id, q]));
