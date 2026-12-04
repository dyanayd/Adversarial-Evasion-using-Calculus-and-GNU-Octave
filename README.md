# AI Email Filter vs. The Hacker: Calculus as an Exploit

Cybersecurity and applied mathematics project (`MAT1011`) modeling how an attacker perturbs file features to push a malicious email attachment past an AI filter, alongside defensive hardening techniques[cite: 2, 12, 13].

## Problem & Feature Setup
Instead of relying only on static file hashes, an AI email gateway evaluates incoming attachments using two numerical features over $(x, y) \in [-2, 2] \times [-2, 2]$:
- **$x$ (Normalized File Entropy):** Measures byte randomness or packing in the file.
- **$y$ (Normalized API Call Rate):** Measures how often sensitive OS or sandbox calls occur (such as writing system directories, spawning background processes, modifying registry run keys, or opening outbound sockets)[cite: 2, 3].

The classifier loss surface $z = f(x, y)$ separates low-loss detection regions (flagged and quarantined) from high-loss regions where classification error rises and evasion can occur[cite: 3].

## Optimization & Surface Analysis
- **First-Order Partial Derivatives & Total Differential:** Evaluates sensitivity of classifier error $f$ with respect to $x$ ($\partial f / \partial x$) and $y$ ($\partial f / \partial y$), approximating total change via $dz = (\partial f / \partial x)\,dx + (\partial f / \partial y)\,dy$.
- **Gradient & Level Curves:** The gradient $\nabla f = \langle \partial f / \partial x,\, \partial f / \partial y \rangle$ points along steepest ascent and is orthogonal ($\nabla f \cdot r'(t) = 0$) to level curves $f(x, y) = c$.
- **Normalized Gradient Ascent:** Updates coordinates iteratively using:

$$p_{k+1} = p_k + \alpha \cdot \frac{\nabla f(p_k)}{\|\nabla f(p_k)\|}$$

  with step size $\alpha = 0.08$ so step length stays bounded across steep or flat regions.
- **Hessian Matrix & Second-Derivative Test:** Uses second partials ($f_{xx}$, $f_{yy}$, $f_{xy}$) and discriminant $D = f_{xx}f_{yy} - (f_{xy})^2$ around stationary points to identify local minima, local maxima, saddle points ($D < 0$), and degenerate cases ($D = 0$)[cite: 4, 5, 6, 7, 8, 9].

## Defensive Countermeasures
- **Adversarial Retraining:** Labels evaded points as malicious and retrains the classifier to reduce error in high-loss regions.
- **Gradient Regularization:** Adds a penalty such as $\lambda \|\nabla f(x, y)\|^2$ during training to flatten steep slopes[cite: 13].

## Repository Files & Notes
- `Maths Project.pdf`: 13-page project dossier covering the loss-surface model, paraboloid walkthrough ($f(x, y) = x^2 + y^2$ from $(0.2, 0.3)$ with $\alpha = 0.08$), four benchmark test surfaces, defense notes, viva Q&A, and Octave code.
- `mathproject.m`: GNU Octave script using the `symbolic` package (`pkg load symbolic`). Review and fix syntax typos from the dossier listing before running in Octave[cite: 2, 10, 11, 12, 13, 14].
