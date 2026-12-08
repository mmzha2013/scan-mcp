# SCAN-MCP

SCAN-MCP is the research artifact for **Agent Smith in Action: Internet-scale, Automated Security Analysis of MCP Tools**, by Mingming Zha, Ying Li, Yuan Tian, and XiaoFeng Wang. The paper was accepted at the 49th IEEE/ACM International Conference on Software Engineering (ICSE 2027).

[Read the preprint on arXiv](https://arxiv.org/abs/2611.36552)

## Research Overview

AI assistants use the Model Context Protocol (MCP) to access tools provided by external servers. A security risk can arise when an assistant uses several tools together, even when each tool appears safe in isolation.

SCAN-MCP combines static analysis with language-model-assisted review to study these risks in MCP server repositories. The paper reports an analysis of 10,121 repositories and a manual evaluation of selected findings. It describes the evaluation methodology, how the findings were validated, and the limits of interpreting results from the full corpus.

## Research Artifact

This repository contains analysis code, sample inputs, and supporting materials for inspecting the study. The preprint describes the study design and evaluation protocol in detail.

For questions about the paper, the artifact, or permission to reuse specific materials, please contact the authors.

## Citation

If you reference SCAN-MCP or its findings, please cite the paper. The BibTeX entry below points to the public preprint.

```bibtex
@misc{zha2026agentsmith,
  title         = {Agent Smith in Action: Internet-scale, Automated Security Analysis of {MCP} Tools},
  author        = {Zha, Mingming and Li, Ying and Tian, Yuan and Wang, XiaoFeng},
  year          = {2026},
  eprint        = {2611.36552},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2611.36552},
  note          = {Accepted at ICSE 2027}
}
```

## Availability and Licensing

The repository is publicly viewable. Reuse, modification, and redistribution of its materials require permission from the rights holders.
