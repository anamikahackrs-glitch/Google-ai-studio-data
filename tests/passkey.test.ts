import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  generatePasskeyKeyPair,
  PasskeyRegistry,
  signPasskeyChallenge,
} from '../src/auth-idp/passkey.ts';

describe('WebAuthn / Passkey Verification Engine', () => {
  it('registers public-key-only P-256 passkey and rejects private key material', async () => {
    const registry = new PasskeyRegistry();
    const { keyPair, publicKeyJwk } = await generatePasskeyKeyPair();

    const record = await registry.registerCredential({
      userId: 'user-passkey-1',
      label: 'MacBook Touch ID',
      publicKeyJwk,
      authenticatorType: 'platform_biometric',
    });

    assert.match(record.credentialId, /^pk_/);
    assert.equal(record.signCount, 0);
    assert.equal('d' in record.publicKeyJwk, false);

    const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
    await assert.rejects(
      () =>
        registry.registerCredential({
          userId: 'user-passkey-1',
          label: 'Bad Key',
          publicKeyJwk: privateJwk,
        }),
      /private key/i
    );
  });

  it('verifies a valid signed challenge and increments signCount', async () => {
    const registry = new PasskeyRegistry();
    const { keyPair, publicKeyJwk } = await generatePasskeyKeyPair();
    const cred = await registry.registerCredential({
      userId: 'user-a',
      label: 'YubiKey 5C',
      publicKeyJwk,
    });

    const ch = registry.issueChallenge('user-a');
    const signature = await signPasskeyChallenge(keyPair.privateKey, ch.challenge);

    const res = await registry.verifyAssertion({
      challengeId: ch.challengeId,
      challenge: ch.challenge,
      credentialId: cred.credentialId,
      userId: 'user-a',
      signature,
      signCount: 1,
    });

    assert.equal(res.verified, true);
    assert.equal(registry.getCredential(cred.credentialId)?.signCount, 1);
  });

  it('blocks challenge replay, expired challenges, wrong keys, cross-user spoofing, and clones', async () => {
    const registry = new PasskeyRegistry({ challengeTtlMs: 60_000 });
    const ownerKeys = await generatePasskeyKeyPair();
    const attackerKeys = await generatePasskeyKeyPair();
    const cred = await registry.registerCredential({
      userId: 'owner',
      label: 'Primary Passkey',
      publicKeyJwk: ownerKeys.publicKeyJwk,
    });

    // 1. Wrong signing key rejected
    const chWrong = registry.issueChallenge('owner');
    const forgedSig = await signPasskeyChallenge(attackerKeys.keyPair.privateKey, chWrong.challenge);
    const wrongRes = await registry.verifyAssertion({
      challengeId: chWrong.challengeId,
      challenge: chWrong.challenge,
      credentialId: cred.credentialId,
      userId: 'owner',
      signature: forgedSig,
      signCount: 1,
    });
    assert.equal(wrongRes.verified, false);
    assert.match(wrongRes.error ?? '', /signature/i);

    // 2. Replay of consumed challenge rejected
    const replaySig = await signPasskeyChallenge(ownerKeys.keyPair.privateKey, chWrong.challenge);
    const replayRes = await registry.verifyAssertion({
      challengeId: chWrong.challengeId,
      challenge: chWrong.challenge,
      credentialId: cred.credentialId,
      userId: 'owner',
      signature: replaySig,
      signCount: 2,
    });
    assert.equal(replayRes.verified, false);
    assert.match(replayRes.error ?? '', /replay/i);

    // 3. Expired challenge rejected
    const chExpired = registry.issueChallenge('owner', 1_000);
    const expSig = await signPasskeyChallenge(ownerKeys.keyPair.privateKey, chExpired.challenge);
    const expRes = await registry.verifyAssertion(
      {
        challengeId: chExpired.challengeId,
        challenge: chExpired.challenge,
        credentialId: cred.credentialId,
        userId: 'owner',
        signature: expSig,
        signCount: 1,
      },
      70_000
    );
    assert.equal(expRes.verified, false);
    assert.match(expRes.error ?? '', /expired/i);

    // 4. Cross-user credential spoofing rejected
    const chSpoof = registry.issueChallenge('attacker');
    const spoofSig = await signPasskeyChallenge(ownerKeys.keyPair.privateKey, chSpoof.challenge);
    const spoofRes = await registry.verifyAssertion({
      challengeId: chSpoof.challengeId,
      challenge: chSpoof.challenge,
      credentialId: cred.credentialId,
      userId: 'attacker',
      signature: spoofSig,
      signCount: 1,
    });
    assert.equal(spoofRes.verified, false);
    assert.match(spoofRes.error ?? '', /does not belong/i);

    // 5. Monotonic signCount check (clone detection)
    const chOk = registry.issueChallenge('owner');
    const okSig = await signPasskeyChallenge(ownerKeys.keyPair.privateKey, chOk.challenge);
    assert.equal(
      (
        await registry.verifyAssertion({
          challengeId: chOk.challengeId,
          challenge: chOk.challenge,
          credentialId: cred.credentialId,
          userId: 'owner',
          signature: okSig,
          signCount: 5,
        })
      ).verified,
      true
    );

    const chClone = registry.issueChallenge('owner');
    const cloneSig = await signPasskeyChallenge(ownerKeys.keyPair.privateKey, chClone.challenge);
    const cloneRes = await registry.verifyAssertion({
      challengeId: chClone.challengeId,
      challenge: chClone.challenge,
      credentialId: cred.credentialId,
      userId: 'owner',
      signature: cloneSig,
      signCount: 4, // regressed counter
    });
    assert.equal(cloneRes.verified, false);
    assert.match(cloneRes.error ?? '', /clone|signCount/i);
  });

  it('rejects revoked passkeys immediately', async () => {
    const registry = new PasskeyRegistry();
    const { keyPair, publicKeyJwk } = await generatePasskeyKeyPair();
    const cred = await registry.registerCredential({
      userId: 'user-rev',
      label: 'Lost Device',
      publicKeyJwk,
    });

    assert.equal(registry.revokeCredential(cred.credentialId), true);
    assert.equal(registry.revokeCredential(cred.credentialId), false);

    const ch = registry.issueChallenge('user-rev');
    const sig = await signPasskeyChallenge(keyPair.privateKey, ch.challenge);
    const res = await registry.verifyAssertion({
      challengeId: ch.challengeId,
      challenge: ch.challenge,
      credentialId: cred.credentialId,
      userId: 'user-rev',
      signature: sig,
      signCount: 1,
    });
    assert.equal(res.verified, false);
    assert.match(res.error ?? '', /revoked/i);
  });
});
