This is the analysis of public academic project GitHub repositories using gitleaks to detect how many of such projects contain at least one leak.
The Python code will create a folder besides it, where the results will be pushed to.

Reproduction Procedure: 
Run these commands in this order:

1.python academ_exec.py collect

2.python academ_exec.py sample

3.python academ_exec.py scan

4.python academ_exec.py summary
