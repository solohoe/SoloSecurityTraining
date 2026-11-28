import { BANK, QUESTION_BY_ID } from '../data/questions';
import { pickPractice, type Question } from './quiz';
import type { QuizAnswer } from './model';

export const networkReviewHref = (question: Question) => `#study/NETP/${question.obj}/${question.id}`;

export function networkReviewQuestion(id: string | undefined, objective: string, domain?: string) {
  const question = id ? QUESTION_BY_ID[id] : undefined;
  return question?.cert === 'NETP' && question.obj === objective && (!domain || question.domain === domain)
    ? question : undefined;
}

export function differentQuestion(missed: Question, answers: QuizAnswer[]) {
  return pickPractice(BANK.filter(({ id }) => id !== missed.id), answers, {
    cert: missed.cert, domain: missed.domain, obj: missed.obj,
  }, 1);
}
