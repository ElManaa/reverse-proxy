// Runs before the first paint, so a saved theme never flashes.
const saved = localStorage.getItem('theme');
if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
