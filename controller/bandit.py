import numpy as np
import pickle
from pathlib import Path

class LinUCB:
    def __init__(self, actions, dim, alpha=0.8):
        self.actions = list(actions)
        self.dim = dim
        self.alpha = alpha
        self.A = {a: np.eye(dim) for a in self.actions}
        self.b = {a: np.zeros(dim) for a in self.actions}
        self.policy_type = "linucb"

    def _theta(self, a):
        return np.linalg.inv(self.A[a]).dot(self.b[a])

    def score(self, context_vec):
        res = {}
        for a in self.actions:
            Ainv = np.linalg.inv(self.A[a])
            theta = Ainv.dot(self.b[a])
            mean = float(np.dot(theta, context_vec))
            s = float(np.sqrt(context_vec.dot(Ainv).dot(context_vec)))
            ucb = mean + self.alpha * s
            res[a] = {"ucb": ucb, "pred": mean}
        return res

    def decide(self, context_vec):
        scores = self.score(context_vec)
        best = max(scores.items(), key=lambda kv: kv[1]["ucb"])[0]
        return best, scores

    def update(self, action, context_vec, reward):
        self.A[action] += np.outer(context_vec, context_vec)
        self.b[action] += reward * context_vec

    def save(self, path):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "wb") as f:
            pickle.dump(self, f)

    @staticmethod
    def load(path):
        with open(path, "rb") as f:
            return pickle.load(f)


class BayesianLinearThompson:
    def __init__(self, actions, dim, beta=0.5):
        self.actions = list(actions)
        self.dim = dim
        self.beta = beta
        self.A = {a: np.eye(dim) for a in self.actions}
        self.b = {a: np.zeros(dim) for a in self.actions}
        self.policy_type = "thompson"

    def _posterior(self, action):
        A_inv = np.linalg.inv(self.A[action])
        mu = A_inv.dot(self.b[action])
        cov = (self.beta ** 2) * A_inv
        return mu, cov

    def decide(self, context_vec):
        samples = {}
        x = np.asarray(context_vec, dtype=float)
        for action in self.actions:
            mu, cov = self._posterior(action)
            theta_sample = np.random.multivariate_normal(mu, cov)
            samples[action] = float(theta_sample.dot(x))
        best = max(samples.items(), key=lambda kv: kv[1])[0]
        return best, {a: {"sample": score} for a, score in samples.items()}

    def update(self, action, context_vec, reward):
        x = np.asarray(context_vec, dtype=float)
        self.A[action] += np.outer(x, x)
        self.b[action] += reward * x

    def save(self, path):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "wb") as f:
            pickle.dump(self, f)

    @staticmethod
    def load(path):
        with open(path, "rb") as f:
            return pickle.load(f)


POLICY_REGISTRY = {
    "linucb": LinUCB,
    "thompson": BayesianLinearThompson
}


def build_policy(policy_name, actions, dim, **kwargs):
    cls = POLICY_REGISTRY.get(policy_name.lower(), LinUCB)
    return cls(actions, dim, **kwargs)

