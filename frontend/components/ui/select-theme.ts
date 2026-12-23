import type { Theme } from 'react-select'

/** Presentation only; options, values and handlers remain owned by each page. */
export const fwSelectTheme = (theme: Theme): Theme => ({
  ...theme,
  borderRadius: 2,
  spacing: { ...theme.spacing, controlHeight: 32, baseUnit: 3 },
  colors: {
    ...theme.colors,
    primary: 'rgb(var(--fw-accent))', primary75: 'rgb(var(--fw-accent-hover))', primary50: 'rgb(var(--fw-selection))', primary25: 'rgb(var(--fw-hover))',
    danger: 'rgb(var(--fw-danger))', dangerLight: 'rgb(var(--fw-danger-tint))',
    neutral0: 'rgb(var(--fw-input))', neutral5: 'rgb(var(--fw-nav))', neutral10: 'rgb(var(--fw-hover))', neutral20: 'rgb(var(--fw-input-border))',
    neutral30: 'rgb(var(--fw-scroll))', neutral40: 'rgb(var(--fw-muted))', neutral50: 'rgb(var(--fw-muted))', neutral60: 'rgb(var(--fw-secondary-text))',
    neutral70: 'rgb(var(--fw-text))', neutral80: 'rgb(var(--fw-text))', neutral90: 'rgb(var(--fw-heading))',
  },
})
