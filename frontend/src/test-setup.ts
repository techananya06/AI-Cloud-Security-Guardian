import '@testing-library/jest-dom'

// Mock ResizeObserver for Recharts under jsdom
class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}
;(globalThis as any).ResizeObserver = ResizeObserverMock
