export const REQUIRED_CLOSE_TASKS=['Phân tích các cảnh báo','Đưa ra các khuyến nghị cho khách hàng'];

export function buildTaskPlan(tasks, closes) {
  const list = Array.isArray(tasks) ? tasks : [];
  const taskSnapshot = list.map(t => ({ id: t.id, title: t.title, group: t.group, status: t.status }));
  const mandatoryTasks = REQUIRED_CLOSE_TASKS.map(title => {
    const found = list.filter(t => String(t.title || '').trim().toLowerCase() === title.toLowerCase());
    return found.length === 1 ? { id: found[0].id, title: found[0].title, group: found[0].group, status: found[0].status, mandatory: true } : null;
  });
  const requiredTasks = mandatoryTasks.filter(Boolean).map(t => ({
    ...t,
    effect: !closes ? 'NO_TASK_MUTATION' : t.status === 'Completed' ? 'SKIP_ALREADY_COMPLETED' : 'COMPLETE_BEFORE_CLOSE'
  }));
  const nativeCloseTasks = closes
    ? list.filter(t => ['Waiting', 'InProgress'].includes(t.status) && !requiredTasks.some(r => r.id === t.id))
        .map(t => ({ id: t.id, title: t.title, group: t.group, status: t.status, mandatory: false }))
    : [];
  let state = 'PREPARED', reviewReason = null;
  if (closes && mandatoryTasks.some(t => !t)) {
    state = 'PENDING_REVIEW';
    reviewReason = 'MANDATORY_NATIVE_TASK_NOT_UNIQUELY_FOUND';
  } else if (closes && list.some(t => !['Waiting', 'InProgress', 'Completed', 'Cancel'].includes(t.status))) {
    state = 'PENDING_REVIEW';
    reviewReason = 'NATIVE_TASK_STATUS_UNRECOGNIZED';
  } else if (closes && mandatoryTasks.some(t => !['Waiting', 'InProgress', 'Completed'].includes(t.status))) {
    state = 'PENDING_REVIEW';
    reviewReason = 'MANDATORY_NATIVE_TASK_STATUS_UNRECOGNIZED';
  }
  return { taskSnapshot, mandatoryTasks, requiredTasks, nativeCloseTasks, state, reviewReason };
}

export function buildSeverityPolicy(closes, authorization = 'operator_approved_plan') {
  return closes ? { from: [3, 4], target: 2, unchanged: [1, 2], beforeClose: true, authorization } : null;
}

