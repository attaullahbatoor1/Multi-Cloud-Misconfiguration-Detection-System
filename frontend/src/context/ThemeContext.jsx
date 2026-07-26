import { createContext, useContext, useEffect, useState } from 'react';

const ThemeContext = createContext();

export const ThemeProvider = ({ children }) => {
  const [theme, setTheme] = useState(() => {
    return localStorage.getItem('mds-theme') || 'dark';
  });

useEffect(() => {
    // ✅ Must be documentElement (<html> tag), NOT document.body
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('mds-theme', theme);
}, [theme]);


  const toggleTheme = () =>
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));

  return (
    <ThemeContext.Provider value={{ theme, toggleTheme }}>
      {children}
    </ThemeContext.Provider>
  );
};

export const useTheme = () => useContext(ThemeContext);
