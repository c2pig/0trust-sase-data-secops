import React from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { SdsPage } from './pages/SdsPage.tsx';

export default function App(): React.ReactElement {
  return (
    <LabLeaseGuard labSlug="sase-data-secops" labTitle="SASE, Data Security & SecOps SOAR">
      <SdsPage />
    </LabLeaseGuard>
  );
}
