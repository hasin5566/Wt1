import type { NotificationOutboxItem } from './store.ts';

export function isMailProviderConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  const hasResend = Boolean(env.RESEND_API_KEY?.trim() && env.MAIL_FROM?.trim());
  const webhook = env.NOTIFICATION_WEBHOOK_URL?.trim() || '';
  const hasWebhook = webhook.startsWith('https://');
  return hasResend || hasWebhook;
}

export async function dispatchNotificationItem(
  item: NotificationOutboxItem,
  fetchFn: typeof fetch = fetch,
  env: NodeJS.ProcessEnv = process.env,
): Promise<'queued_no_mail_provider' | 'sent' | 'failed'> {
  const resendKey = env.RESEND_API_KEY?.trim();
  const mailFrom = env.MAIL_FROM?.trim();
  const webhookUrl = env.NOTIFICATION_WEBHOOK_URL?.trim();

  if (resendKey && mailFrom) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetchFn('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: mailFrom,
          to: [item.recipientEmail],
          subject: `[WhiteHat Agency] Order ${item.orderId}: ${item.event.replace(/_/g, ' ')}`,
          text: `${item.note}\n\nOrder ID: ${item.orderId}\nEvent: ${item.event}\nTimestamp: ${item.createdAt}`,
        }),
        signal: controller.signal,
      });
      return response.ok ? 'sent' : 'failed';
    } catch {
      return 'failed';
    } finally {
      clearTimeout(timer);
    }
  }

  if (webhookUrl && webhookUrl.startsWith('https://')) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetchFn(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: item.id,
          orderId: item.orderId,
          event: item.event,
          recipientEmail: item.recipientEmail,
          note: item.note,
          createdAt: item.createdAt,
        }),
        signal: controller.signal,
      });
      return response.ok ? 'sent' : 'failed';
    } catch {
      return 'failed';
    } finally {
      clearTimeout(timer);
    }
  }

  return 'queued_no_mail_provider';
}
