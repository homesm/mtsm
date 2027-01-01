import { render } from 'preact';
import { App } from './app';
import { preferredLanguage, setLanguage } from './i18n';
import { checkSession } from './state';
import { applyTheme } from './theme';
import './styles/tokens.css';
import './styles/base.css';
import './styles/components.css';
import './styles/pages.css';

applyTheme();
const root = document.getElementById('app');
void setLanguage(preferredLanguage())
  .catch(() => setLanguage('en'))
  .finally(() => {
    if (root) render(<App />, root);
    void checkSession();
  });
