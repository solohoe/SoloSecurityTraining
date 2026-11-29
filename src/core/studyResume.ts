import type { AppData } from './model';
import { lessonRecallKey } from './lessonRecall';
import { STUDY_ORDER } from './study';
import { certMap } from '../data/objectives';
import { networkLessons } from '../data/networkCourse';
import { studyTopics } from '../data/studyTopics';
import type { CertId } from '../labs/types';

export const certificationTopicId = (domain: string, title: string) =>
  `${domain}-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/-$/, '')}`;

const topics = new Map(STUDY_ORDER.map((cert) => [cert, certMap(cert).domains
  .filter(({ foundation }) => !foundation).flatMap((domain) => cert === 'NETP'
    ? domain.objectives.map(({ id }) => ({ id, title: networkLessons.get(id)!.title, domain: domain.id }))
    : studyTopics(cert, domain.id).map(({ title }) => ({
      id: certificationTopicId(domain.id, title), title, domain: domain.id,
    })))]));

export function studyResume(data: AppData, now: number) {
  const location = data.settings.lastStudy;
  const topic = location && topics.get(location.cert)?.find(({ id }) => id === location.topic);
  const cert: CertId = topic && location ? location.cert : 'NETP';
  const due = STUDY_ORDER.map((id) => ({
    cert: id,
    count: (topics.get(id) ?? []).filter(({ id: topicId }) => {
      const progress = data.flash[lessonRecallKey(topicId, id)];
      return progress && progress.due <= now;
    }).length,
  })).filter(({ count }) => count > 0);
  const review = due.find((entry) => entry.cert === cert) ?? due[0];
  const practice = topic
    ? `#questions/${cert}/${topic.domain}${cert === 'NETP' ? '/' + topic.id : ''}`
    : '#study/NETP/1.1';
  return {
    cert, topic, practice, review,
    href: topic ? `#study/${cert}/${topic.id}` : '#study/NETP',
    dueCount: due.reduce((count, entry) => count + entry.count, 0),
  };
}
