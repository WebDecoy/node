import fixture from './fixtures/human-agent-handoff.json';
import { observeHumanAgentHandoff } from './handoff';

describe('human-agent handoff observation', () => {
  it.each(fixture.cases)('$name', ({ windows, status, actors, directions, atQ }) => {
    const result = observeHumanAgentHandoff(windows);
    expect(result.status).toBe(status);
    expect(result.runs.map(({ actor }) => actor)).toEqual(actors);
    expect(result.handoffs.map(({ direction }) => direction)).toEqual(directions);
    expect(result.handoffs.map(({ atQ: at }) => at)).toEqual(atQ);
  });
});
