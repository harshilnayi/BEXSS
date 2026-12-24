// keystroke_demo.js — local lab demo: sends each key pressed on the page to
// callback_listener.py on this machine. Does nothing on a page that is not
// served from the loopback interface.
(function () {
  const local = ["localhost", "127.0.0.1", "[::1]"];
  if (!local.includes(location.hostname)) return;   // refuse non-local pages
  const port = 9000;                                 // listener port
  document.onkeypress = function (e) {
    fetch(`http://127.0.0.1:${port}/log?key=` + encodeURIComponent(e.key));
  };
})();
