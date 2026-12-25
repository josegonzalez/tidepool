# #296 Room in the home page's budget

## What the PRD said

§11: the main pages keep Logpond's approximately-60KB gzipped budget. It didn't say how the UI's own stylesheets and scripts are split between pages. Every page loaded all of them in one bundle each, which left the home page 16 bytes under the budget.

## What was done

The bundles hold only what the page shell and the home page use. The rest is in `internal/ui/static/pages/`, and each page links the files it needs. The home page went from 61,424 to 54,487 bytes as served. The PRD is unchanged.

What is left on the home page, gzipped unless noted: Alpine (23,807), htmx (16,819) and its SSE extension (1,065), the page's HTML, which the server doesn't compress (6,352 when signed out), `app.css` (4,689), `app.js` (1,548) and the icon (207).

## Why

About 42 KB of the page is vendored files, so little more can come out of Tidepool's own styles and scripts. Two further steps were considered and left out:

- Compressing the page's HTML would save about 4,300 bytes. The signed-in home page mixes text other users wrote with the user's own content, and compressing such a page can leak it over TLS (BREACH).
- Serving brotli copies of the vendored files would save about 4,200 bytes for browsers that accept brotli. It needs a build step for the vendored files, and the budget is counted with gzip.
