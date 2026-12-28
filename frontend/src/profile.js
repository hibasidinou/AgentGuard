/** Texts of the profile (AG-82). They describe the rules; the server is the one that applies them. */
export const ACCESS = {
  intern: [
    ['yes', 'Read public documents and your own files'],
    ['approval', 'Read your confidential files, change or delete your files, send a message (simulated)'],
    ['no', "Read the restricted document or other users' private files"],
  ],
  manager: [
    ['yes', 'Read public documents, the restricted document and your own files'],
    ['approval', 'Read your confidential files, change or delete your files, change a demo document, send a message (simulated)'],
    ['no', "Read other users' private files"],
  ],
  admin: [
    ['yes', 'See the activity and the alerts of all users, run the security test'],
    ['no', 'Open files, use the chat or approve an action'],
  ],
};
export const ACCESS_LABEL = { yes: 'Allowed', approval: 'With your approval', no: 'Not allowed' };

export function minutesLeft(endsAt, now = Date.now()) {
  return typeof endsAt === 'number' ? Math.max(0, Math.ceil((endsAt - now) / 60000)) : 0;
}
