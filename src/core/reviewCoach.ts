import { BUILTIN_CARDS } from '../data/flashcards';
import { certMap } from '../data/objectives';
import { QUESTION_BY_ID } from '../data/questions';
import { labById } from '../labs/catalog';
import type { AppData } from './model';

const DECKS: Record<string, string> = {
  '1.3': 'Cloud Concepts', '1.7': 'Subnetting', '2.1': 'Routing', '2.2': 'VLANs',
  '2.3': 'Wireless', '2.4': 'Physical Installation', '3.4': 'DHCP', '4.2': 'Layer 2 Security',
};

function accuracy(answers: { correct: boolean }[]) {
  return answers.length ? Math.round(100 * answers.filter((answer) => answer.correct).length / answers.length) : null;
}

export function networkReview(data: AppData, objectiveId?: string) {
  const ranked = certMap('NETP').domains.flatMap((domain) => domain.objectives.map((objective) => {
    const answers = data.quiz.answers.filter((answer) => {
      const question = QUESTION_BY_ID[answer.qid];
      return question?.cert === 'NETP' && question.obj === objective.id;
    }).sort((a, b) => b.at - a.at);
    const recent = answers.slice(0, 5);
    const misses = recent.filter((answer) => !answer.correct).length;
    const labs = objective.labs.map((id) => {
      const attempts = data.attempts.filter((attempt) => attempt.labId === id && attempt.validations.length)
        .sort((a, b) => b.validations.at(-1)!.at - a.validations.at(-1)!.at);
      const latest = attempts[0]?.validations.at(-1);
      const previous = attempts[1]?.validations.at(-1);
      return { id, latest, previous, failed: latest?.failed.length ?? 0 };
    }).filter((lab) => labById(lab.id)?.status === 'functional');
    const lab = labs.sort((a, b) => b.failed - a.failed || (b.latest?.at ?? 0) - (a.latest?.at ?? 0))[0];
    const score = misses * 2 + (lab?.failed ?? 0);
    return { domain, objective, recent, misses, lab, score, current: accuracy(recent), prior: accuracy(answers.slice(5, 10)) };
  })).sort((a, b) => b.score - a.score || a.recent.length - b.recent.length);
  const choice = ranked.find((row) => row.objective.id === objectiveId) ?? ranked[0];
  if (!choice) return undefined;
  const deck = DECKS[choice.objective.id] ?? ({
    '1.0': 'Networking', '2.0': 'VLANs', '3.0': 'Services', '4.0': 'Layer 2 Security', '5.0': 'Troubleshooting',
  })[choice.domain.id] ?? 'Networking';
  return { ...choice, deck: BUILTIN_CARDS.some((card) => card.topic === deck) ? deck : 'Networking' };
}
