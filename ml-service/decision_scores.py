"""Shared offline scoring policies. Attack-mass candidates are experimental."""
import numpy as np
import hashlib
from pathlib import Path


def model_policy(bundle):
    policy = bundle.get('decision_policy', 'argmax')
    expected = bundle.get('decision_code_sha256')
    if policy not in ('argmax', 'attack_mass'):
        raise ValueError('Unsupported decision policy')
    if (expected is not None or policy == 'attack_mass') and expected != hashlib.sha256(Path(__file__).read_bytes()).hexdigest():
        raise ValueError('Model was created with a different decision scorer')
    return policy


def decision_scores(probabilities, classes, policy='argmax'):
    probabilities = np.asarray(probabilities)
    classes = np.asarray(classes)
    if probabilities.ndim != 2 or probabilities.shape[1] != len(classes):
        raise ValueError('Invalid probability array')
    benign = np.flatnonzero(classes == 'benign')
    attacks = np.flatnonzero(classes != 'benign')
    if len(benign) != 1 or len(attacks) == 0:
        raise ValueError('Model must have one benign class and at least one attack class')
    if policy == 'argmax':
        best = probabilities.argmax(axis=1)
        labels = classes[best]
        scores = probabilities[np.arange(len(best)), best]
        eligible = labels != 'benign'
    elif policy == 'attack_mass':
        # Probability mass across attack classes; the strongest class is descriptive.
        best = attacks[probabilities[:, attacks].argmax(axis=1)]
        labels = classes[best]
        scores = 1.0 - probabilities[:, benign[0]]
        eligible = np.ones(len(best), dtype=bool)
    else:
        raise ValueError('Unsupported decision policy')
    return labels, np.round(scores, 4), eligible
