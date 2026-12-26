import { withWebDecoy } from '@webdecoy/nextjs';
import { tripwire } from '@webdecoy/node';

export default withWebDecoy({
  mode: 'monitor',
  rules: [tripwire({ paths: ['/api/demo/decoy'] })],
});

export const config = { matcher: ['/api/demo/:path*'] };
