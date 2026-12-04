const element = (id) => document.getElementById(id);
const status = element('status');
const keyInput = element('operator-key');
const dashboard = element('dashboard');
let key = '';
let generation = 0;
let lastFeed = '';

async function request(path, token, options = {}) {
  const response = await fetch(`/bridge/operator/${path}`, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    cache: 'no-store'
  });
  if (!response.ok) {
    throw new Error(response.status === 401 ? 'Operator token rejected.' :
      response.status === 409 ? 'This review was already decided or expired.' : 'Dashboard unavailable.');
  }
  return response.json();
}

function textNode(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function reviewCard(review) {
  const card = document.createElement('section');
  card.className = 'card';
  card.append(textNode('h3', review.path), textNode('p', `Review ${review.id} · ${review.state}${review.outcome ? ` · ${review.outcome}` : ''}`));
  if (review.preview) card.append(textNode('pre', review.preview));
  if (review.state === 'pending') {
    for (const [label, state] of [['Approve', 'approved'], ['Deny', 'denied']]) {
      const button = textNode('button', label);
      button.className = state === 'approved' ? 'btn primary' : 'btn ghost';
      button.addEventListener('click', async () => {
        const token = key;
        const current = ++generation;
        card.querySelectorAll('button').forEach((control) => { control.disabled = true; });
        try {
          await request(`reviews/${encodeURIComponent(review.id)}`, token, {
            method: 'POST', body: JSON.stringify({ state })
          });
          if (current === generation) status.textContent = `Review ${state}.`;
        } catch (error) {
          if (current === generation) status.textContent = error.message;
        }
        await refresh(token, current);
      });
      card.append(button);
    }
  }
  return card;
}

async function refresh(token, current) {
  if (!token || current !== generation) return;
  try {
    const data = await request('feed', token);
    if (current !== generation) return;
    const signature = JSON.stringify(data);
    if (signature === lastFeed && !dashboard.hidden) return;
    lastFeed = signature;
    element('reviews').replaceChildren(...(data.reviews.length ? data.reviews.map(reviewCard) :
      [textNode('p', 'No reviews received yet.')]));
    const counts = { ALLOW: 0, ASK: 0, BLOCK: 0 };
    for (const call of data.calls) counts[call.decision] += 1;
    element('totals').textContent = `Recent calls · ${counts.ALLOW} allowed · ${counts.ASK} asked · ${counts.BLOCK} blocked`;
    element('calls').replaceChildren(...data.calls.map((call) =>
      textNode('li', `${new Date(call.at * 1000).toLocaleTimeString()} · ${call.tool} · ${call.decision}`)));
    dashboard.hidden = false;
    element('sign-out').hidden = false;
  } catch (error) {
    if (current === generation) {
      dashboard.hidden = true;
      status.textContent = error.message;
    }
  }
}

element('operator').addEventListener('submit', (event) => {
  event.preventDefault();
  key = keyInput.value;
  keyInput.value = '';
  dashboard.hidden = true;
  lastFeed = '';
  status.textContent = '';
  refresh(key, ++generation);
});

element('sign-out').addEventListener('click', () => {
  key = '';
  ++generation;
  for (const id of ['reviews', 'calls', 'totals', 'status']) element(id).replaceChildren();
  dashboard.hidden = true;
  element('sign-out').hidden = true;
  keyInput.focus();
});

window.setInterval(() => {
  if (!dashboard.hidden && !dashboard.contains(document.activeElement)) refresh(key, generation);
}, 4000);
