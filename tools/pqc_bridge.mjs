// Internal test bridge; only ephemeral synthetic inputs, never a service.
import * as c from 'node:crypto';
import { readFileSync } from 'node:fs';
const x = JSON.parse(readFileSync(0, 'utf8'));
const bytes = v => Buffer.from(v, 'hex');
const privateKey = c.createPrivateKey({key: bytes(x.key), format: 'der', type: 'pkcs8'});
const publicKey = c.createPublicKey(privateKey);
if (x.operation === 'kem' && ['ml-kem-768', 'ml-kem-1024'].includes(privateKey.asymmetricKeyType)) {
  const {sharedKey, ciphertext} = c.encapsulate(publicKey);
  console.log(JSON.stringify({secret: sharedKey.toString('hex'), ciphertext: ciphertext.toString('hex'),
    decapsulated: c.decapsulate(privateKey, bytes(x.ciphertext)).toString('hex')}));
} else if (x.operation === 'signature' && ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'].includes(privateKey.asymmetricKeyType)) {
  const message = bytes(x.message), context = bytes(x.context), signature = bytes(x.signature);
  console.log(JSON.stringify({verified: c.verify(null, message, {key: publicKey, context}, signature),
    rejected: !c.verify(null, message, {key: publicKey, context: Buffer.from('different')}, signature),
    signature: c.sign(null, message, {key: privateKey, context}).toString('hex')}));
} else throw new Error('unsupported test operation or key');
