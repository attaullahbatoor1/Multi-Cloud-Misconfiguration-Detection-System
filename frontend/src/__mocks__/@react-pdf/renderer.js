// Mock for @react-pdf/renderer — this package is not compatible with Jest/jsdom
module.exports = {
  pdf: jest.fn(() => ({
    toBlob: jest.fn(() => Promise.resolve(new Blob())),
  })),
  Document: 'Document',
  Page: 'Page',
  View: 'View',
  Text: 'Text',
  StyleSheet: {
    create: (styles) => styles,
  },
};
