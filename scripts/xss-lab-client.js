const SAMPLE = '<img src=x onerror=alert("XSS")>';
let pendingAlert = null;

function showAlert(message) {
  const result = document.getElementById('vulnerable-event');
  if (!result) { pendingAlert = message; return; }
  result.dataset.hit = 'true';
  result.classList.add('active');
  result.textContent = '스크립트 실행: alert(' + JSON.stringify(String(message).slice(0, 120)) + ')';
}

window.addEventListener('message', event => {
  const frame = document.getElementById('vulnerable-frame');
  if (!frame || event.source !== frame.contentWindow) return;
  const data = event.data;
  if (!data || data.lab !== 'xss' || data.kind !== 'alert') return;
  showAlert(data.message);
});

document.addEventListener('DOMContentLoaded', () => {
  const field = document.getElementById('comment');
  document.getElementById('fill-example')?.addEventListener('click', () => {
    field.value = SAMPLE;
    field.focus();
  });
  if (pendingAlert !== null) showAlert(pendingAlert);
  for (const id of ['vulnerable', 'secure']) {
    const result = document.getElementById(id + '-event');
    setTimeout(() => {
      if (result?.dataset.hit) return;
      result.textContent = id === 'secure'
        ? '스크립트 실행 신호가 없습니다. 첫 번째 화면과 댓글 표시를 비교해 보세요.'
        : '스크립트 실행 신호가 없습니다. 예제 입력을 저장해 다시 확인해 보세요.';
      if (id === 'secure') result.classList.add('safe');
    }, 700);
  }
});
