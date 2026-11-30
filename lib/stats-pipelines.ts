// MongoDB aggregation pipelines for the ranking and mission statistics.
// Kept free of imports so tests/ can load it with Node's type stripping.

/** Top learners by the sum of their best mission scores (signed-in users only). */
export function rankingPipeline(limit = 10) {
  return [
    { $unwind: '$wargame' },
    { $group: {
      _id: '$userId',
      score: { $sum: '$wargame.bestScore' },
      solved: { $sum: { $cond: [{ $gt: ['$wargame.clears', 0] }, 1, 0] } },
      lastSolvedAt: { $max: '$wargame.solvedAt' },
    } },
    { $match: { score: { $gt: 0 } } },
    // Ties: whoever reached the score first ranks higher.
    { $sort: { score: -1, lastSolvedAt: 1, _id: 1 } },
    { $limit: limit },
    { $addFields: { uid: { $convert: { input: '$_id', to: 'objectId', onError: null, onNull: null } } } },
    { $lookup: { from: 'users', localField: 'uid', foreignField: '_id', as: 'user', pipeline: [{ $project: { _id: 0, name: 1 } }] } },
    { $project: { _id: 0, userId: '$_id', score: 1, solved: 1, lastSolvedAt: 1, name: { $ifNull: [{ $first: '$user.name' }, '학습자'] } } },
  ];
}

/** Per-mission attempt statistics from the attempt log (last 30 days, guests included). */
export function missionStatsPipeline() {
  const count = (kind: string, success?: boolean) => ({ $sum: { $cond: [success === undefined ? { $eq: ['$kind', kind] } : { $and: [{ $eq: ['$kind', kind] }, { $eq: ['$success', success] }] }, 1, 0] } });
  return [
    { $group: {
      _id: '$missionId',
      attacks: count('attack'),
      attackSuccess: count('attack', true),
      defenses: count('defense'),
      defenseSuccess: count('defense', true),
      submits: count('submit'),
      solves: count('submit', true),
      players: { $addToSet: '$ownerKey' },
      solvers: { $addToSet: { $cond: [{ $and: [{ $eq: ['$kind', 'submit'] }, '$success'] }, '$ownerKey', '$$REMOVE'] } },
    } },
    { $project: { _id: 0, missionId: '$_id', attacks: 1, attackSuccess: 1, defenses: 1, defenseSuccess: 1, submits: 1, solves: 1, players: { $size: '$players' }, solvers: { $size: '$solvers' } } },
  ];
}

/** "박다혜" → "박*혜", "Kim" → "K*m", "이수" → "이*". Names on the public ranking are masked. */
export function maskName(name: string) {
  const chars = [...(name || '학습자').trim()];
  if (chars.length <= 1) return `${chars[0] ?? '?'}*`;
  if (chars.length === 2) return `${chars[0]}*`;
  return `${chars[0]}${'*'.repeat(Math.min(chars.length - 2, 5))}${chars[chars.length - 1]}`;
}
