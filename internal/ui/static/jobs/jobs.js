// A job's page (templates/pages/job.html), which loads this file, follows the job's output
// stream (GET /api/jobs/{id}/output, from where the page's output
// ends): each piece is appended to the output, which keeps showing its
// end while the reader hasn't scrolled away from it, and a change of the
// job's state, or its end, reloads the page, whose header, details and
// artifacts follow the state. The browser reconnects by itself, from the
// last piece it got.
function followJob() {
  const output = document.querySelector("[data-job-stream]");
  const panel = document.getElementById("job-panel");
  if (!output || !panel) {
    return;
  }
  const source = new EventSource(output.dataset.jobStream);
  const decoder = new TextDecoder();
  const reload = () => {
    source.close();
    window.location.reload();
  };
  source.addEventListener("output", (event) => {
    const piece = JSON.parse(event.data);
    const bytes = Uint8Array.from(atob(piece.data), (c) => c.charCodeAt(0));
    const atEnd = output.scrollTop + output.clientHeight >= output.scrollHeight - 4;
    output.append(decoder.decode(bytes, { stream: true }));
    if (atEnd) {
      output.scrollTop = output.scrollHeight;
    }
  });
  source.addEventListener("state", (event) => {
    if (JSON.parse(event.data).state !== panel.dataset.state) {
      reload();
    }
  });
  source.addEventListener("end", reload);
  output.scrollTop = output.scrollHeight;
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", followJob);
} else {
  followJob();
}
