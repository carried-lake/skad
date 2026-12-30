(function () {
  "use strict";

  if (!("EventSource" in window)) {
    return;
  }

  var DEBOUNCE_MS = 1000;
  var temporizador = null;
  var recargaPendiente = false;

  function enCampoEditable() {
    var elemento = document.activeElement;
    if (!elemento) {
      return false;
    }
    var etiqueta = elemento.tagName ? elemento.tagName.toLowerCase() : "";
    return etiqueta === "input" || etiqueta === "textarea" ||
      etiqueta === "select" || elemento.isContentEditable === true;
  }

  function recargar() {
    window.location.reload();
  }

  function programarRecarga() {
    if (temporizador !== null) {
      return;
    }
    temporizador = window.setTimeout(function () {
      temporizador = null;
      if (document.hidden) {
        recargaPendiente = true;
        return;
      }
      if (enCampoEditable()) {
        return;
      }
      recargar();
    }, DEBOUNCE_MS);
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && recargaPendiente) {
      recargaPendiente = false;
      if (!enCampoEditable()) {
        recargar();
      }
    }
  });

  var fuente = new EventSource("/panel/events");
  fuente.addEventListener("scan", programarRecarga);
})();
