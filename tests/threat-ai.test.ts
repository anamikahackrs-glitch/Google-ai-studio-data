import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { haversineDistanceKm, scoreLoginAnomaly } from '../src/threat-ai/scoring.ts';

describe('AI-Driven Threat Scoring Engine', () => {
  it('computes accurate Haversine distance between Tokyo and Frankfurt', () => {
    const distance = haversineDistanceKm(35.6762, 139.6503, 50.1109, 8.6821);
    assert.ok(distance > 9000 && distance < 9600, `Expected ~9300km, got ${distance}`);
  });

  it('scores benign baseline logins as low risk without auto-blocking', () => {
    const assessment = scoreLoginAnomaly(
      {
        lat: 37.7749,
        lon: -122.4194,
        prevLat: 37.78,
        prevLon: -122.41,
        minutesSinceLastLogin: 120,
        failedAttemptsLast5Min: 0,
        deviceFingerprint: 'fp-trusted-mac',
        knownDeviceFingerprints: ['fp-trusted-mac'],
        apiRequestsPerMinute: 12,
        baselineApiRequestsPerMinute: 10,
        newCountry: false,
      },
      'high'
    );
    assert.equal(assessment.level, 'low');
    assert.equal(assessment.score, 0);
    assert.equal(assessment.autoBlock, false);
  });

  it('blocks impossible travel combined with velocity, device drift, and API spike', () => {
    const assessment = scoreLoginAnomaly(
      {
        lat: 50.1109,
        lon: 8.6821,
        prevLat: 35.6762,
        prevLon: 139.6503,
        minutesSinceLastLogin: 20,
        failedAttemptsLast5Min: 12,
        deviceFingerprint: 'fp-unknown-bot',
        knownDeviceFingerprints: ['fp-trusted-mac'],
        apiRequestsPerMinute: 150,
        baselineApiRequestsPerMinute: 10,
        newCountry: true,
      },
      'high'
    );
    assert.equal(assessment.level, 'critical');
    assert.equal(assessment.score, 100);
    assert.equal(assessment.autoBlock, true);
    assert.ok(assessment.travelSpeedKmh && assessment.travelSpeedKmh > 20_000);
    assert.ok(assessment.reasons.some((r) => /impossible travel/i.test(r)));
  });

  it('respects configurable auto-block threshold sensitivity', () => {
    const event = {
      failedAttemptsLast5Min: 5, // +22
      deviceFingerprint: 'fp-new', // +18
      knownDeviceFingerprints: ['fp-old'],
      apiRequestsPerMinute: 35, // +15 (3.5x)
      baselineApiRequestsPerMinute: 10,
      newCountry: false,
    };

    const strict = scoreLoginAnomaly(event, 'medium');
    assert.equal(strict.score, 55);
    assert.equal(strict.level, 'high');
    assert.equal(strict.autoBlock, true);

    const relaxed = scoreLoginAnomaly(event, 'critical');
    assert.equal(relaxed.autoBlock, false);
  });
});
