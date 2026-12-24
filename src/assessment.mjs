import {hash,read,save,lookup} from './journal.mjs';

function key({platform,tenant,id}) {
  return ['assessment',platform,tenant.trim().toLowerCase(),String(id).trim()];
}

export function latestAssessment(input) {
  const assessment = read(key(input));
  const legacy = lookup(input);
  if (!assessment || legacy.recordedAt > assessment.recordedAt) return legacy;
  return assessment;
}

export function recordAssessment(input) {
  const {platform,tenant,id,report,evidenceVersion} = input;
  if (!report) throw Error('REPORT_REQUIRED');
  const assessment = {
    schemaVersion:2,platform,tenant,id,report,recordedAt:Date.now(),
    evidenceVersion:evidenceVersion ?? null
  };
  return save(key(input),assessment);
}

export function compareAssessment(input, evidence) {
  const evidenceVersion = hash(evidence);
  const previous = latestAssessment(input);
  const matches = previous.evidenceVersion === evidenceVersion && previous.report?.verdict!=='Indeterminate';
  return {
    ...input, evidenceVersion,
    previous:previous.report ? previous : null,
    evidenceMatches:matches,
    reusable:matches && previous.schemaVersion===2 && Date.now()-previous.recordedAt<300000 && !previous.report?.gap && !previous.report?.warnings?.length
  };
}
