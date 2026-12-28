import React from 'react';
import { AUTHORS, COPYRIGHT, PROJECT, USAGE } from '../about.js';

/** Authors, scope and conditions of use (AG-82). */
export default function About() {
  return (
    <section className="panel">
      <h1>About AgentGuard</h1>
      <p>An AI assistant for documents, with a security gateway that allows or blocks every action of the AI.</p>
      <h2>Authors</h2>
      <ul>{AUTHORS.map(name => <li key={name}>{name}</li>)}</ul>
      <p>{PROJECT}.</p>
      <h2>Scope</h2>
      <ul>
        <li>Local demonstration with fictional users and documents.</li>
        <li>Text files only. Messages are simulated: nothing is really sent.</li>
        <li>Not a finished security product, and not meant for production.</li>
      </ul>
      <h2>Conditions of use</h2>
      <p>{USAGE} Ask the authors before reusing or publishing it.</p>
      <p><small>{COPYRIGHT}</small></p>
    </section>
  );
}
