import { afterEach, describe, expect, it } from 'vitest';
import { ICAO_APPENDIX_D } from '../bac/vectors';
import { isSpecimen, setDocument } from './state';

const specimen = {
  documentNumber: ICAO_APPENDIX_D.documentNumber,
  dateOfBirth: ICAO_APPENDIX_D.dateOfBirth,
  dateOfExpiry: ICAO_APPENDIX_D.dateOfExpiry,
};

afterEach(() => setDocument(specimen));

describe('ICAO worked-example recognition', () => {
  it('recognizes equivalent normalized document-number input', () => {
    setDocument({ ...specimen, documentNumber: 'l898902c' });
    expect(isSpecimen()).toBe(true);
  });

  it('does not label a different document as the ICAO example', () => {
    setDocument({ ...specimen, documentNumber: 'L898902D' });
    expect(isSpecimen()).toBe(false);
  });
});
