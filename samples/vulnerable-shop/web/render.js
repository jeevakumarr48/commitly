const { exec } = require('child_process');

function renderReview(el, review) {
  el.innerHTML = review.body;
}

function calc(expr) {
  return eval(expr);
}

function thumbnail(file) {
  exec(`convert ${file} -resize 64x64 thumb.png`, () => {});
}

module.exports = { renderReview, calc, thumbnail };
