export function browserSignals() {
  return {
    webdriver: navigator.webdriver === true,
    languages: navigator.languages?.length || 0,
    screen_width: screen.width || 0,
    screen_height: screen.height || 0,
  };
}
