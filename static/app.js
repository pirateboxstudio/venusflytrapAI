'use strict';
let token = '';
const status = document.querySelector('#status');
const history = document.querySelector('#history');
async function request(options = {}) {
  if (!token) throw new Error('Connect with the server token first.');
  const response = await fetch('/api/incidents', { ...options, headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' } });
  if (!response.ok) throw new Error(response.status === 401 ? 'Invalid server token.' : `Request failed (${response.status}).`);
  return response.json();
}
async function refresh() {
  try {
    const incidents = await request();
    history.replaceChildren();
    if (!incidents.length) history.textContent = 'No incidents recorded.';
    for (const item of incidents) {
      const article = document.createElement('article');
      const title = document.createElement('h3');
      title.textContent = `${item.device} — ${item.category.replaceAll('_', ' ')}`;
      const time = document.createElement('p'); time.textContent = new Date(item.created).toLocaleString();
      const details = document.createElement('p'); details.textContent = item.details;
      const advice = document.createElement('p'); advice.textContent = `Suggested next step: ${item.guidance}`;
      article.append(title, time, details, advice); history.append(article);
    }
    status.textContent = 'Connected. Refresh to see changes from other devices.';
  } catch (error) { status.textContent = error.message; }
}
document.querySelector('#connect').addEventListener('submit', event => { event.preventDefault(); token = document.querySelector('#token').value; document.querySelector('#token').value = ''; refresh(); });
document.querySelector('#refresh').addEventListener('click', refresh);
document.querySelector('#incident').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    await request({ method: 'POST', body: JSON.stringify({ device: document.querySelector('#device').value, category: document.querySelector('#category').value, details: document.querySelector('#details').value }) });
    event.target.reset(); await refresh();
  } catch (error) { status.textContent = error.message; }
});
