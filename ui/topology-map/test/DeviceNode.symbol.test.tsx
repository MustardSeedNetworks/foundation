/**
 * DeviceNode.symbol.test.tsx — locks the symbol-and-label node shape (#2056).
 *
 * The node used to be a 280x180 card carrying the name, the type, the first
 * IP and up to three protocol chips. It is now a device symbol with the name
 * beneath it, so the facts that left the canvas have to be reachable from the
 * node itself. The words are the product's: it passes them in as the
 * description.
 */
import { render, within } from '@testing-library/react';
import { ReactFlowProvider } from '@xyflow/react';
import { describe, expect, it } from 'vitest';
import { DeviceSymbolNode } from '../src/DeviceNode.js';
import type { DeviceNodeData } from '../src/types.js';

function renderNode(data: Partial<DeviceNodeData> = {}, description = 'edge-router-01') {
  const { container } = render(
    <ReactFlowProvider>
      <DeviceSymbolNode
        data={
          {
            label: 'edge-router-01',
            type: 'router',
            ips: ['10.0.0.1', '10.0.1.1'],
            protocols: ['BGP', 'OSPF', 'SNMP'],
            ...data,
          } as DeviceNodeData
        }
        description={description}
      />
    </ReactFlowProvider>,
    { container: document.body.appendChild(document.createElement('div')) },
  );
  return within(container).getByTestId('topology-device-node');
}

describe('DeviceSymbolNode — symbol and label', () => {
  it('draws the device symbol as inline SVG so the PNG export can rasterise it', () => {
    const svg = renderNode().querySelector('svg');
    expect(svg).not.toBeNull();
    expect(svg?.querySelector('path')).not.toBeNull();
  });

  it('keeps the device name on the canvas', () => {
    expect(renderNode().textContent).toContain('edge-router-01');
  });

  it('drops the IP and protocol detail the card used to carry', () => {
    const node = renderNode();
    expect(node.textContent).not.toContain('10.0.0.1');
    expect(node.textContent).not.toContain('BGP');
  });

  it('names the node with the description the product builds', () => {
    expect(renderNode({}, 'router 10.0.0.1 BGP').getAttribute('aria-label')).toBe(
      'router 10.0.0.1 BGP',
    );
  });

  it('forwards a tooltip description and click to the button', () => {
    let clicked = 0;
    const { container } = render(
      <ReactFlowProvider>
        <DeviceSymbolNode
          data={{ label: 'sw', type: 'switch' } as DeviceNodeData}
          description="sw"
          aria-describedby="tip-1"
          onClick={() => {
            clicked += 1;
          }}
        />
      </ReactFlowProvider>,
      { container: document.body.appendChild(document.createElement('div')) },
    );
    const button = within(container).getByTestId('topology-device-node');
    expect(button.getAttribute('aria-describedby')).toBe('tip-1');
    button.click();
    expect(clicked).toBe(1);
  });

  it('draws a different symbol for a different device type', () => {
    const router = renderNode({ type: 'router' }).querySelector('path')?.getAttribute('d');
    const ap = renderNode({ type: 'access_point' }).querySelector('path')?.getAttribute('d');
    expect(router).toBeTruthy();
    expect(ap).not.toBe(router);
  });
});
