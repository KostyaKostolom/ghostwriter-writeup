# ghostwriter-writeup
Ghostwriter — Shellmates BSides CTF Writeup

A writeup for the Ghostwriter challenge from the Shellmates BSides CTF.

Flag

shellmates{GH0STWR1T3R_SA1D_Y0UR_D0CUM3NTS_W3R3_C0NF1D3NT1AL}

Challenge Summary

Ghostwriter is a Flask-based document workspace app where users store and convert ODP/PPTX presentations. Documents can be private, shared with the workspace, or restricted. The flag is embedded in a restricted presentation owned by another user, which the logged-in demo account has no permission to view.

Vulnerabilities Found
Information disclosure — a dashboard view meant to show only titles of restricted documents also leaks their internal document IDs.
Path traversal in the conversion worker — absolute file paths used as media references inside an uploaded document aren't properly sandboxed, letting an attacker make the worker embed arbitrary server files (such as its own log file) into a converted output file.
IDOR in conversion result endpoint — the endpoint that returns a finished conversion's output only checks that the requester is in the same workspace, not that they own the job, letting anyone fetch any workspace member's converted file if they know the job ID.
Exploit Path
Log in using the demo account credentials shown on the login page.
Browse the document list to find the restricted document's internal ID (leaked via the "closed to you" section).
Craft a presentation with a media reference pointing at the worker's internal log file instead of a real image.
Upload and convert that presentation; the resulting file contains the worker's log, which reveals the job ID of the victim's own conversion.
Use that job ID against the result-download endpoint to fetch the victim's converted file directly.
Open the recovered file to find the flag on its final slide.
