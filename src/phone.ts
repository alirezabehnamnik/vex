/** Whether this is the Android app: some things only exist on a PC. */
export const phone = () => /Android/.test(navigator.userAgent);
