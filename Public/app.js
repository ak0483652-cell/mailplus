const $ = (id) => document.getElementById(id);
const connectBtn = $('connect-btn');
const refreshBtn = $('refresh-btn');
const notice = $('notice');
let timer = null;

function setNotice(message, type = '') {
  notice.textContent = message;
  notice.className = `notice ${type}`.trim();
  notice.classList.remove('hidden');
}
function formatDate(value) {
  if (!value) return 'Date unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}
function safeText(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
}
async function getJSON(url, options = {}) {
  const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store', ...options });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
function renderMessages(messages) {
  const list = $('email-list');
  list.innerHTML = '';
  if (!messages.length) {
    setNotice('No regular emails to show yet. Authentication and account-recovery messages are intentionally excluded.');
    return;
  }
  notice.classList.add('hidden');
  list.innerHTML = messages.map((message) => `
    <article class="email-row">
      <div class="sender" title="${safeText(message.from)}">${safeText(message.from || 'Unknown sender')}</div>
      <div class="subject" title="${safeText(message.subject)}">${safeText(message.subject || '(no subject)')}</div>
      <time class="date">${safeText(formatDate(message.date))}</time>
      <span class="${message.unread ? 'unread-dot' : 'read-dot'}" title="${message.unread ? 'Unread' : 'Read'}"></span>
      <pre class="email-body">${safeText(message.bodyText || message.snippet || '(no content)')}</pre>
    </article>`).join('');
}
async function loadMessages() {
  refreshBtn.disabled = true;
  $('list-status').textContent = 'Refreshing…';
  try {
    const data = await getJSON('/api/gmail/messages');
    const messages = data.messages || [];
    renderMessages(messages);
    $('total-count').textContent = messages.length;
    $('unread-count').textContent = messages.filter((m) => m.unread).length;
    $('last-checked').textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    $('list-status').textContent = 'Up to date';
  } catch (error) {
    setNotice(error.message, 'error');
    $('list-status').textContent = 'Could not refresh';
  } finally {
    refreshBtn.disabled = false;
  }
}
async function checkStatus() {
  try {
    const status = await getJSON('/api/gmail/status');
    const pill = $('connection-pill');
    if (status.connected) {
      pill.className = 'pill online';
      pill.innerHTML = '<i></i> Gmail connected';
      $('account-email').textContent = status.email || 'Connected Gmail account';
      connectBtn.textContent = 'Disconnect';
      connectBtn.dataset.action = 'disconnect';
      await loadMessages();
      if (!timer) timer = setInterval(loadMessages, 30000);
    } else {
      pill.className = 'pill muted';
      pill.innerHTML = '<i></i> Not connected';
      $('account-email').textContent = 'Not connected';
      connectBtn.textContent = 'Connect Gmail';
      connectBtn.dataset.action = 'connect';
      $('total-count').textContent = '—';
      $('unread-count').textContent = '—';
      $('last-checked').textContent = '—';
      $('email-list').innerHTML = '';
      $('list-status').textContent = 'Waiting for Gmail';
      setNotice('Connect your Gmail account to load recent email notifications.');
      if (timer) { clearInterval(timer); timer = null; }
    }
  } catch (error) {
    setNotice(error.message, 'error');
  }
}
connectBtn.addEventListener('click', async () => {
  if (connectBtn.dataset.action !== 'disconnect') {
    window.location.href = '/auth/google';
    return;
  }
  connectBtn.disabled = true;
  try {
    await getJSON('/auth/logout', { method: 'POST' });
    await checkStatus();
  } catch (error) {
    setNotice(error.message, 'error');
  } finally {
    connectBtn.disabled = false;
  }
});
refreshBtn.addEventListener('click', loadMessages);
checkStatus();
