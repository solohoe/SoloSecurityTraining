import { CATALOG } from '../labs/catalog';
import { completedSocProjects, projectMarkdown } from './socProject';
import type { AppData } from './model';

export function portfolioProjects(data: AppData) {
  return CATALOG.flatMap((lab) => {
    const attempts = data.attempts.filter((attempt) => attempt.labId === lab.id && attempt.status === 'success')
      .sort((a, b) => (b.endedAt ?? b.startedAt) - (a.endedAt ?? a.startedAt));
    const external = data.labs[lab.id]?.external ?? [];
    if (!attempts.length && !external.length) return [];
    return [{
      lab,
      latest: attempts[0],
      successful: attempts.length,
      external: [...external].sort((a, b) => b.at - a.at),
    }];
  });
}

const quote = (text: string) => text.split(/\r?\n/).map((line) => `> ${line}`).join('\n');

export function skillsReport(data: AppData) {
  const report = ['# Training skills report', '', 'Evidence comes from simulator attempts and self-reported lab experience.'];
  for (const run of completedSocProjects(data)) report.push('', projectMarkdown(run).trimEnd().replace(/^# /, '## '));
  for (const { lab, latest, successful, external } of portfolioProjects(data)) {
    report.push('', `## ${lab.id} ${lab.title}`);
    if (latest) {
      report.push('', '**Simulated training**', '', `Successful attempts: ${successful}. Latest mode: ${latest.mode}.`);
      if (latest.score !== undefined) report.push(`Latest simulator score: ${latest.score}%.`);
      report.push('', ...lab.objectives.map((objective) => `- ${objective}`));
      if (latest.reflection.trim()) report.push('', 'Learner reflection', '', quote(latest.reflection));
    }
    for (const entry of external) {
      report.push('', '**Self-reported external lab experience**', '', quote([entry.date, entry.note].filter(Boolean).join(' · ')));
    }
  }
  return report.join('\n') + '\n';
}
