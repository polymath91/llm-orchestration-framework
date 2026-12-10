![Relay AI project banner](assets/banner.svg)

# Relay AI

Iterative developer workflows need to select useful source context and determine whether a model turn completed. Relay explores those problems through source analysis and versioned browser mediated prototypes.

## Implemented functionality

- AST indexing provides Python declaration and source views.
- Playwright supports browser mediated model interaction.
- Selected candidates check observed output and local state before advancing an iteration.
- Versioned files capture composer and reliability experiments.

## Technology stack

Python, Playwright, Python AST, Git, PyAutoGUI and Pillow in the dependency manifest.

## Architecture

```mermaid
flowchart LR
    S[Selected source tree] --> I[AST index] --> B[Bounded workflow context]
    B --> M[Browser model turn] --> V[Response and state checks]
    V --> D[Candidate decision]
    D --> B
```

## Data and execution flow

Source analysis produces a focused context view. A candidate coordinates a model turn, observes workflow state and decides when to advance. The diagram represents the design across the visible prototype files.

## Engineering decisions

Structured source views reduce the context volume. Candidate state checks reduce ambiguity when browser and local state change between turns.

## Repository structure

| Path | Responsibility |
| --- | --- |
| [`context_reader.py`](context_reader.py) | Python AST indexing |
| [`relay.py`](relay.py) | Base orchestration prototype |
| [`relay_v52.py`](relay_v52.py) | Versioned candidate |
| [`relay_v52_composer_fix.py`](relay_v52_composer_fix.py) | Composer experiment |
| [`relay_v52_reliable.py`](relay_v52_reliable.py) | Turn and candidate state checks |
| [`requirements.txt`](requirements.txt) | Package manifest |

## Setup and limitations

The reliability candidate imports support modules absent from this snapshot, including relay_v42 and relay_v50. External UI compatibility and complete execution were unverified.

## Security and privacy

Treat source context and model output as untrusted. Keep credentials and authenticated browser sessions out of public source and review proposed changes in an isolated checkout.

## Developer

Nihar Thatikonda · Applied AI and Software Developer

[GitHub profile](https://github.com/polymath91) · [Developer portfolio](https://nihar-thatikonda.pages.dev)
