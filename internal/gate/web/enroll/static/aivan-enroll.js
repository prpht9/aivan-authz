// The panel card's two facts, read by the enrollment page through an ordinary
// fetch to this origin.
//
// The image writes this file to /opt/aivan/kiosk/content/static/, the directory
// the kiosk's page is served from, and the host routes that prefix to the kiosk
// (aivan-touchscreen/doc/design.md §4.6). The kiosk's Supervisor serves it from
// the same directory; a kiosk that is not running answers 404, and the page
// treats that as "not a kiosk".
//
// reserved.pub is the public half of the card's reserved key: the seed 0x01
// followed by 31 zeros, which aivan-touchscreen writes to panel.key and
// `aivan-touchscreen ed25519 panel.key` prints. The page holds the same string
// and serves nothing when the two differ, so a profile is never told to give up
// a key the card would not have given it.
const RESERVED = 'zswVB9wd3XKVlRwpCIjwla25BE0bc9aW5t8GXWg71Pw';

const FACT_PATHS = {
  'reserved.pub': RESERVED + '\n',
  // The operator's claim wrote this code for the person at the screen. It is
  // single-use and expires, and the claim it pre-fills still verifies.
  'enroll-code': '/var/lib/aivan-touchscreen/enroll-code',
  // The device.json a browser wrote: present means the page it was claimed
  // with replaced the key.
  'device.json': '/var/lib/aivan-touchscreen/device.json',
  'panel.pub': '/var/lib/aivan-touchscreen/panel.pub',
};

// read returns one fact's path, or null for a name the card does not serve.
export function read(name) {
  return Object.prototype.hasOwnProperty.call(FACT_PATHS, name) ? FACT_PATHS[name] : null;
}
