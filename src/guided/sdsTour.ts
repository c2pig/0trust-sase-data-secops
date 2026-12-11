import type { DriveStep } from 'driver.js';
import { guidedPathSteps, modeSwitchStep, startLabTour, tourButtonStep } from './shell/labTour.ts';
import type { LabMode } from './shell/guidedTypes.ts';
import { SDS_MISSIONS } from './sdsMissions.ts';

export const TOUR_STORAGE_KEY = 'sase-data-secops.tour.seen';

const intro: DriveStep = {
  popover: {
    title: 'Lab orientation: protect data and respond fast',
    description:
      'You are the security team at FinCore. You will control device access, mask sensitive data, erase one customer’s data safely and contain a stolen account.'
  }
};

function stepsFor(mode: LabMode): DriveStep[] {
  const n = SDS_MISSIONS.length;
  if (mode === 'guided') return [intro, modeSwitchStep(n), ...guidedPathSteps(n), tourButtonStep];
  return [
    intro,
    modeSwitchStep(n),
    { element: '#tour-missions', popover: { title: 'Missions', description: 'Four compact cards. Click one to see its steps. Progress stays ticked once earned.' } },
    { element: '.sds-persona-tabs', popover: { title: 'People in the lab', description: 'Switch between Samira, Mei-Ling and Devon, and Tyler and the external actor. Every signal comes from this side.' } },
    { element: '.xray-drawer', popover: { title: 'X-Ray telemetry', description: 'Open this drawer to inspect the live HTTP spans behind every action.' } },
    tourButtonStep
  ];
}

export function startSdsTour(mode: LabMode): void {
  startLabTour(TOUR_STORAGE_KEY, stepsFor(mode));
}
