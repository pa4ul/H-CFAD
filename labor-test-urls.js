const laborTestUrls = [
    // --- POSITIV-SET (Known Fingerprinting) ---
    "https://browserleaks.com/canvas",
    "https://amiunique.org/fingerprint",
    "https://pixelscan.net/fingerprint-check",
    "https://webbrowsertools.com/canvas-fingerprint/",
    "https://camoufox.com/tests/canvas",

    // --- NEGATIV-SET (Legitimate Canvas Usage) ---
    "https://www.chartjs.org/docs/latest/samples/bar/vertical.html",
    "https://shiffman.net/p5/canvas/",
    "https://codepen.io/grafixgeek/pen/jMbByb",
    "https://donwilson.github.io/agario-clone/"
];

module.exports = laborTestUrls;
